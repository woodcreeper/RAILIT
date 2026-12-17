# frozen_string_literal: true

module Rea
  # Evaluate declared obligations and cited evidence only. Verifier commands,
  # owner paths, target locations and fixture descriptions are opaque data.
  class Ledger
    NAMES = %w[build_reconstruction_obligation_ledger].freeze
    PROVIDER = { "id" => "rea-javascript-application-workflows", "name" => "REA JavaScript application workflows", "version" => "1" }.freeze
    SUBJECT = { "identity" => { "kind" => "unknown", "reason" => "derived-from-linked-evidence" }, "name" => nil, "local_path" => nil }.freeze
    LAYERS = %w[cli protocol electron persistence process runtime packaging native-abi application other].freeze
    STATUSES = %w[unowned characterized implemented verified contradicted blocked out-of-scope unknown].freeze
    STATES = %w[candidate observed reviewed unknown].freeze
    AUTHORITIES = %w[unit integration protocol renderer packaged-process native-abi live-observation external].freeze
    ACCEPTED = {
      "unit" => AUTHORITIES, "integration" => %w[integration protocol renderer packaged-process native-abi live-observation],
      "protocol" => %w[protocol packaged-process live-observation], "renderer" => %w[renderer packaged-process live-observation],
      "packaged-process" => %w[packaged-process live-observation], "native-abi" => %w[native-abi],
      "live-observation" => %w[live-observation], "external" => %w[external]
    }.freeze
    PROOF_AUTHORITY = {
      "unit" => %w[shipped-artifact controlled-replay], "integration" => %w[controlled-replay],
      "protocol" => %w[controlled-replay external-service], "renderer" => %w[controlled-replay external-service],
      "packaged-process" => %w[controlled-replay], "native-abi" => %w[shipped-artifact controlled-replay],
      "live-observation" => %w[controlled-replay external-service], "external" => %w[external-service]
    }.freeze

    ID = { type: "string", pattern: "\\A[A-Za-z][A-Za-z0-9._:/-]*\\z" }.freeze
    CASE = { enum: %w[positive negative malformed cancellation teardown] }.freeze
    AUTH = { enum: AUTHORITIES }.freeze
    BOOL = { type: "boolean" }.freeze
    TEXT = Reconstruction::TEXT
    SHA = Reconstruction::SHA
    EID = Reconstruction::EVIDENCE_ID

    def self.fields(**keys) = Reconstruction.fields(**keys)
    def self.list(item, minimum = 0) = Reconstruction.list(item, minimum)
    def self.nullable(item) = Unknowns.nullable(item)

    REVIEW = fields(obligation_id: ID, obligation_version: Unknowns::POSITIVE, title: TEXT, family: TEXT,
      application_layer: { enum: LAYERS }, required: BOOL, required_case_kinds: list(CASE, 1),
      required_original_authority: { enum: %w[static runtime process external] },
      required_fixture_authority: AUTH, required_verifier_authority: AUTH, requires_parser_type: BOOL,
      dependency_obligation_ids: list(ID), residual_unknown_ids: list(ID), unavailable_authority: list(TEXT),
      required_next_evidence: list(TEXT), review_evidence_ids: list(EID, 1), disposition: { enum: %w[active blocked out-of-scope] },
      target: fields(artifact_sha256: nullable(SHA), location: TEXT,
        application_node_id: nullable({ type: "string", pattern: "\\Ajag_node_[a-f0-9]{64}\\z" }),
        semantic_node_id: nullable({ type: "string", pattern: "\\Ajsrg_node_[a-f0-9]{64}\\z" })))
    BINDING = fields(obligation_id: ID, owner: fields(module_path: TEXT, symbol: TEXT, owner_sha256: SHA),
      parser_type: nullable(fields(parser: TEXT, schema: TEXT, domain_type: TEXT)),
      original_cases: list(fields(kind: CASE, evidence_id: EID, location: TEXT)),
      fixtures: list(fields(fixture_id: ID, case_kind: CASE, authority: AUTH, evidence_ids: list(EID, 1))),
      verifier: nullable(fields(verifier_id: ID, claim_id: ID, command: TEXT, authority: AUTH,
        status: { enum: %w[pass fail unknown unsupported skipped] }, result_evidence_id: EID, enumerated_obligation_ids: list(ID, 1),
        nondeterminism: fields(mode: { enum: %w[total-order partial-order finite-traces] }, specification: TEXT))))
    INPUT = fields(evidence_bundle: { type: "object", required: %w[records unknowns] }, reviewed_obligations: list(REVIEW),
      manifest: fields(bindings: list(BINDING), contradictions: list(fields(obligation_id: ID, evidence_ids: list(EID, 2)))))
    PROOF = fields(bindings: list(fields(obligation_id: ID, obligation_version: Unknowns::POSITIVE, owner_sha256: SHA,
      fixtures: list(fields(fixture_id: ID, case_kind: CASE, passed: BOOL)),
      verifiers: list(fields(verifier_id: ID, claim_id: ID, passed: BOOL))), 1))

    def self.call(name, args)
      require "json_schemer"
      @schema ||= JSONSchemer.schema(INPUT)
      @proof ||= JSONSchemer.schema(PROOF)
      raise Error, "Invalid reconstruction ledger request." unless NAMES.include?(name) && @schema.valid?(args)
      new(args, @proof).build
    end

    def initialize(args, proof_schema)
      @records = Evidence.records(args["evidence_bundle"]).to_h { |row| [row["evidence_id"], row] }
      @proof_schema, @proofs = proof_schema, {}
      @reviews = group(args["reviewed_obligations"])
      @bindings = group(args.dig("manifest", "bindings"))
      @contradictions = group(args.dig("manifest", "contradictions"))
      @links = evidence_links
    end

    def build
      rows = @reviews.keys.sort.map { |id| evaluate(id, @reviews[id]) }
      dependencies(rows)
      limits = limitations
      ledger = {
        "schema" => "ReconstructionObligationLedger", "status" => status(rows, limits),
        "coverage" => { "status" => limits.empty? ? "complete" : "partial" },
        "summary" => summary(rows), "reports" => reports(rows),
        "ownership_graph" => canonical(rows.filter_map do |row|
          owner = row.dig("binding", "owner")
          owner.slice("module_path", "symbol").merge("obligation_id" => row["obligation_id"]) if owner
        end),
        "dependency_graph" => canonical(rows.flat_map do |row|
          row["dependency_obligation_ids"].map { |id| { "obligation_id" => row["obligation_id"], "depends_on_obligation_id" => id } }
        end),
        "obligations" => rows, "evidence_links" => @links, "limitations" => limits
      }
      ledger["closure_digest"] = Evidence.digest(ledger.merge("schema" => "ReconstructionObligationClosure"))
      identity = ledger.slice("schema", "closure_digest").merge("evidence_ids" => @records.keys, "obligation_ids" => @reviews.keys.sort)
      ledger["ledger_id"] = "rol_#{Evidence.digest(identity)}"
      Evidence.create(SUBJECT, NAMES.first, ledger, provider: PROVIDER, parameters: ledger.slice("ledger_id", "closure_digest"),
        predicate_type: "rea.reconstruction-obligation-ledger", authority: "analyst-inference", confidence: "inferred",
        links: @links, limitations: limits)
    end

    private

    def group(rows)
      rows.map { |row| trim(row) }.group_by { |row| row["obligation_id"] }
    end

    def trim(value)
      case value
      when String then value.gsub(/\A[[:space:]\uFEFF]+|[[:space:]\uFEFF]+\z/, "")
      when Array then value.map { |item| trim(item) }
      when Hash then value.transform_values { |item| trim(item) }
      else value
      end
    end

    def canonical(rows)
      rows.sort_by { |row| JSON.generate(row, rfc8785: true) }
    end

    def evidence_links
      refs = @reviews.values.flatten.flat_map { |row| row["review_evidence_ids"] }
      raise Error, "Reviewed obligation Evidence is missing." unless refs.all? { |id| @records.key?(id) }
      @bindings.each_value do |entries|
        entries.each do |entry|
          entry["original_cases"].each { |item| refs << item["evidence_id"] }
          entry["fixtures"].each { |item| refs.concat(item["evidence_ids"]) }
          refs << entry.dig("verifier", "result_evidence_id") if entry["verifier"]
        end
      end
      @contradictions.each_value { |entries| entries.each { |entry| refs.concat(entry["evidence_ids"]) } }
      refs.uniq.sort
    end

    def limitations
      limits = []
      @records.each_value do |row|
        if %w[analyze_javascript_application reconcile_javascript_runtime project_managed_application_graph].include?(row["operation"])
          limits << "Automatic graph candidate generation is unavailable for Application Evidence #{row["evidence_id"]}."
        elsif row["operation"] == "capture_process_scenario" && row["predicate_type"] == "rea.process-capture"
          limits << "Process candidate generation and original process authority are unavailable for Evidence #{row["evidence_id"]}."
        end
      end
      limits << "No reconstruction obligations were derived; closure cannot be claimed." if @reviews.empty?
      missing = ((@bindings.keys | @contradictions.keys) - @reviews.keys).sort
      limits << "Manifest entries reference unknown obligations: #{missing.join(", ")}." if missing.any?
      count = (@links - @records.keys).size
      limits << "The ledger retains #{count} Evidence reference(s) absent from the input bundle; closure cannot be claimed." if count.positive?
      limits.sort
    end

    def evaluate(id, definitions)
      review = definitions.first
      row = review.except("review_evidence_ids", "disposition")
      refs = definitions.flat_map do |definition|
        definition["review_evidence_ids"].map do |ref|
          record = @records.fetch(ref)
          state = case record["authority"]
          when "shipped-artifact" then "candidate"
          when "external-service" then record["confidence"] == "observed" ? "observed" : "reviewed"
          else "reviewed"
          end
          { "evidence_id" => ref, "authority" => record["authority"], "state" => state, "location" => "/evidence/#{ref}" }
        end
      end
      state = "reviewed"
      if definitions.size > 1
        refs = refs.uniq.sort_by { |ref| ref["evidence_id"] }
        states = refs.map { |ref| ref["state"] }
        state = %w[observed candidate reviewed].find { |s| states.include?(s) }
        %w[residual_unknown_ids unavailable_authority required_next_evidence].each do |key|
          row[key] = definitions.flat_map { |d| d[key] }.uniq.sort
        end
      end
      bindings = @bindings.fetch(id, [])
      binding = bindings.first if bindings.one?
      cases = binding ? binding["original_cases"].uniq.sort_by { |item| item.values_at("kind", "evidence_id", "location") } : []
      row.merge!("origin" => "reviewed", "authority_references" => refs, "source_state" => state,
        "observed_cases" => cases, "binding" => binding, "diagnostics" => [])
      add(row, "duplicate-definition", "Multiple candidate definitions share this obligation ID.") if definitions.size > 1
      add(row, "missing-owner", "No reconstruction manifest binding owns this obligation.") if bindings.empty?
      add(row, "ambiguous-owner", "Multiple reconstruction manifest bindings claim this obligation.") if bindings.size > 1
      if binding
        if row["requires_parser_type"] && !binding["parser_type"]
          add(row, "missing-parser-type", "This boundary requires an explicit parser, schema, and domain type.")
        end
        fixtures(row, binding["fixtures"])
        verifier(row, binding["verifier"])
      end
      originals(row)
      add(row, "blocked", "Reviewed disposition marks this obligation blocked.") if review["disposition"] == "blocked"
      add(row, "out-of-scope", "Reviewed disposition marks this obligation out of scope; it remains visible.") if review["disposition"] == "out-of-scope"
      conflicts = @contradictions.fetch(id, [])
      absent = conflicts.flat_map { |c| c["evidence_ids"] }.uniq.reject { |ref| @records.key?(ref) }
      add(row, "contradiction-evidence-missing", "Contradiction references missing Evidence: #{absent.join(", ")}.") if absent.any?
      if conflicts.any? { |c| c["evidence_ids"].all? { |ref| @records.key?(ref) } }
        add(row, "contradiction", "Authenticated contradictory Evidence reopens this obligation.")
      end
      row["residual_unknown_ids"].each { |key| add(row, "residual-unknown", "Residual unknown remains visible: #{key}.") }
      row["unavailable_authority"].each { |text| add(row, "unavailable-authority", text) }
      row["status"] = obligation_status(row)
      row
    end

    def original?(id, required)
      record = @records[id]
      return false unless record && record["confidence"] == "observed"
      case required
      when "static" then record["authority"] == "shipped-artifact"
      when "runtime" then %w[controlled-replay external-service].include?(record["authority"])
      when "external" then record["authority"] == "external-service"
      else false
      end
    end

    def originals(row)
      cases, required = row.values_at("observed_cases", "required_original_authority")
      cases.each do |item|
        ref = item["evidence_id"]
        add(row, "missing-original-case", "Original #{item["kind"]} case references Evidence #{ref}, which is absent from the bundle.") unless @records.key?(ref)
      end
      row["required_case_kinds"].uniq.each do |kind|
        matches = cases.select { |item| item["kind"] == kind }
        if matches.empty?
          add(row, "missing-original-case", "Original #{kind} behavior has not been observed.")
        elsif matches.none? { |item| original?(item["evidence_id"], required) }
          add(row, "weak-original-case-authority", "Original #{kind} behavior lacks #{required} Evidence.")
        end
      end
      observed = row["authority_references"].any? do |ref|
        (ref["state"] == "observed" || (required == "static" && ref["state"] == "candidate")) && original?(ref["evidence_id"], required)
      end
      unless observed || cases.any? { |item| original?(item["evidence_id"], required) }
        add(row, "static-only", "No #{required} authority characterizes the original finite behavior.")
      end
    end

    def fixtures(row, fixtures)
      required = row["required_fixture_authority"]
      fixtures.each do |fixture|
        fixture["evidence_ids"].each do |id|
          next if @records.key?(id)
          add(row, "missing-case", "#{fixture["case_kind"]} fixture #{fixture["fixture_id"]} references Evidence #{id}, which is absent from the bundle.")
        end
      end
      row["required_case_kinds"].uniq.each do |kind|
        matches = fixtures.select { |f| f["case_kind"] == kind }
        if matches.empty?
          add(row, "missing-case", "Required #{kind} fixture is missing.")
          next
        end
        failures = matches.flat_map do |item|
          item["evidence_ids"].filter_map { |id| qualify(row, id, item, "fixtures", %w[fixture_id case_kind]) }
        end.uniq.sort
        if matches.any? { |item| !ACCEPTED.fetch(required).include?(item["authority"]) } || failures.include?("insufficient-authority")
          add(row, "weak-fixture-authority", "#{kind} fixture lacks #{required} authority.")
        end
        next if failures.empty?
        code = failures.include?("failed-proof") ? "fixture-failed" : "inapplicable-fixture-proof"
        add(row, code, "#{kind} fixture proof qualification: #{failures.join(", ")}.")
      end
    end

    def verifier(row, check)
      return add(row, "missing-verifier", "No verifier claim is bound to this obligation.") unless check
      unless check["enumerated_obligation_ids"].include?(row["obligation_id"])
        add(row, "verifier-does-not-enumerate", "The verifier claim does not enumerate this obligation ID.")
      end
      required = row["required_verifier_authority"]
      unless ACCEPTED.fetch(required).include?(check["authority"])
        add(row, "weak-verifier-authority", "Verifier authority does not satisfy #{required}.")
      end
      failure = qualify(row, check["result_evidence_id"], check, "verifiers", %w[verifier_id claim_id])
      if failure == "missing-evidence"
        add(row, "missing-verifier-result", "The latest verifier result Evidence is absent from the bundle.")
      elsif failure
        code = { "failed-proof" => "verifier-failed", "insufficient-authority" => "weak-verifier-authority" }
        add(row, code.fetch(failure, "inapplicable-verifier-proof"), "Verifier proof qualification: #{failure}.")
      end
      if check["status"] != "pass"
        add(row, check["status"] == "fail" ? "verifier-failed" : "verifier-unavailable", "Latest verifier status is #{check["status"]}.")
      end
    end

    def qualify(row, id, item, collection, keys)
      record = @records[id]
      return "missing-evidence" unless record
      return "unobserved-proof" unless record["confidence"] == "observed"
      unless record["predicate_type"] == "rea.reconstruction-proof" && record["operation"] == "verify_reconstruction_obligations"
        return "unrecognized-proof"
      end
      # A single proof often covers the entire manifest. Validate and index
      # its bindings once, retaining duplicates so a failure cannot be lost.
      unless @proofs.key?(id)
        data = record["normalized_result"]
        @proofs[id] = @proof_schema.valid?(data) && data["bindings"].group_by { |b| b["obligation_id"] }
      end
      return "invalid-proof" unless @proofs[id]
      return "insufficient-authority" unless PROOF_AUTHORITY.fetch(item["authority"]).include?(record["authority"])
      entries = @proofs[id][row["obligation_id"]]
      return "obligation-mismatch" unless entries
      entries = entries.select { |b| b["owner_sha256"] == row.dig("binding", "owner", "owner_sha256") }
      return "owner-mismatch" if entries.empty?
      entries.select! { |b| b["obligation_version"] == row["obligation_version"] }
      return "revision-mismatch" if entries.empty?
      outcomes = entries.flat_map { |b| b[collection] }.select { |check| check.values_at(*keys) == item.values_at(*keys) }
      return "claim-mismatch" if outcomes.empty?
      "failed-proof" unless outcomes.all? { |o| o["passed"] }
    end

    def add(row, code, detail)
      row["diagnostics"] << { "code" => code, "detail" => detail }
    end

    def codes(row)
      row["diagnostics"].map { |item| item["code"] }
    end

    def obligation_status(row)
      issues = codes(row)
      return "out-of-scope" if issues.include?("out-of-scope")
      return "blocked" if issues.include?("blocked")
      return "contradicted" if issues.include?("contradiction")
      return "unknown" if issues.intersect?(%w[duplicate-definition residual-unknown unavailable-authority])
      return "unowned" unless row["binding"]
      issues.empty? ? "verified" : "implemented"
    end

    # Propagate open prerequisites once along each reverse edge, including cycles.
    def dependencies(rows)
      dependents = Hash.new { |h, id| h[id] = [] }
      open = Set.new
      rows.each do |row|
        open << row["obligation_id"] unless row["status"] == "verified"
        row["dependency_obligation_ids"].uniq.each do |id|
          dependents[id] << row
          open << id unless @reviews.key?(id)
        end
      end
      queue = open.to_a
      queue.each do |id|
        dependents[id].each do |row|
          if @reviews.key?(id)
            add(row, "dependency-open", "Dependency obligation is not verified: #{id}.")
          else
            add(row, "dependency-missing", "Dependency obligation is missing: #{id}.")
          end
          row["status"] = "blocked" unless %w[contradicted out-of-scope].include?(row["status"])
          queue << row["obligation_id"] if open.add?(row["obligation_id"])
        end
      end
      rows.each do |row|
        row["diagnostics"] = row["diagnostics"].uniq.sort_by { |item| "#{item["code"]}:#{item["detail"]}" }
      end
    end

    def status(rows, limits)
      required = rows.select { |r| r["required"] && r["status"] != "verified" }
      return "failed" if required.any? { |r| r["status"] == "contradicted" || codes(r).intersect?(%w[verifier-failed fixture-failed]) }
      return "unknown" if limits.any? || required.any? { |r| r["status"] == "unknown" }
      required.empty? ? "ready" : "open"
    end

    def summary(rows)
      required = rows.select { |row| row["required"] }
      {
        "total" => rows.size, "required" => required.size, "verified" => rows.count { |row| row["status"] == "verified" },
        "required_open" => required.count { |row| row["status"] != "verified" },
        "by_status" => count_by(STATUSES, rows) { |row| row["status"] },
        "by_application_layer" => count_by(LAYERS, rows) { |row| row["application_layer"] },
        "by_evidence_authority" => count_by(Evidence::AUTHORITY, rows) { |row| row["authority_references"].map { |ref| ref["authority"] }.uniq },
        "by_source_state" => count_by(STATES, rows) { |row| row["source_state"] }
      }
    end

    def count_by(keys, rows, &block)
      counts = rows.flat_map(&block).tally
      keys.map { |key| { "key" => key, "count" => counts.fetch(key, 0) } }
    end

    def reports(rows)
      ids = ->(code) { rows.filter_map { |row| row["obligation_id"] if codes(row).include?(code) } }
      { "missing_owner_obligation_ids" => ids.call("missing-owner"), "missing_verifier_obligation_ids" => ids.call("missing-verifier"),
        "contradicted_obligation_ids" => ids.call("contradiction"), "residual_unknown_ids" => rows.flat_map { |r| r["residual_unknown_ids"] }.uniq.sort }
    end
  end
end
