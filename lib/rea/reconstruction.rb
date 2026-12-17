# frozen_string_literal: true

require "date"
require "set"
require "time"

module Rea
  # A coverage request is a self-contained document. Paths and verifier IDs are
  # declarations only. No verifier is executed and no host paths are opened.
  class Reconstruction
    NAMES = %w[evaluate_reconstruction_coverage].freeze
    ID = { type: "string", pattern: "\\A[A-Za-z][A-Za-z0-9._:/-]{0,199}\\z" }.freeze
    TEXT = { type: "string", pattern: "[^[:space:]\\uFEFF]" }.freeze
    SHA = { type: "string", pattern: Evidence::SHA.source }.freeze
    EVIDENCE_ID = { type: "string", pattern: Evidence::ID.source }.freeze
    POSITIVE = Unknowns::POSITIVE
    AUTHORITIES = {
      "shipped-artifact" => %w[shipped-artifact], "controlled-replay" => %w[controlled-replay],
      "live-observation" => %w[controlled-replay external-service], "external" => %w[external-service]
    }.freeze
    PACKAGE_KINDS = %w[build clean-install package-contents runtime-routing authority-independence].freeze
    FAILED = %w[verifier-failed active-contradiction authority-routing-detected owner-path-missing
      owner-undistributed package-proof-failed].freeze
    UNKNOWN = %w[verifier-result-stale verifier-result-incompatible verifier-result-ambiguous verifier-unknown
      active-unknown owner-path-unknown owner-distribution-unknown authority-routing-unknown package-proof-unknown].freeze

    def self.fields(**properties)
      { type: "object", properties: properties, required: properties.keys.map(&:to_s), additionalProperties: false }
    end

    def self.list(items, min = 0)
      { type: "array", items: items, minItems: min }
    end

    EVIDENCE = list(EVIDENCE_ID, 1)
    OWNER = { oneOf: [
      fields(disposition: { const: "implemented" }, owner_path: TEXT, owner_export: Unknowns.nullable(TEXT),
        owner_sha256: SHA, path_state: { enum: %w[present missing unknown] },
        package_state: { enum: %w[distributed missing unknown] }, authority_route: { enum: %w[none detected unknown] }),
      fields(disposition: { enum: %w[external non-goal] }, rationale: TEXT)
    ] }.freeze
    COVERAGE = fields(
      evidence_bundle: { type: "object", required: %w[records unknowns] },
      artifacts: list(fields(artifact_id: ID, artifact_sha256: SHA, version: TEXT, environment_sha256: SHA, evidence_ids: EVIDENCE)),
      surfaces: list(fields(surface_id: ID, family: TEXT, artifact_id: ID, occurrence_id: Unknowns.nullable(TEXT),
        location: TEXT, authority: { enum: %w[observed derived inferred historical external] },
        dependency_surface_ids: list(ID), evidence_ids: EVIDENCE)),
      owners: list(fields(surface_id: ID, ownership: OWNER)),
      claims: list(fields(claim_id: ID, title: TEXT, kind: TEXT, surface_ids: list(ID, 1),
        required_dimensions: list(ID, 1), required_authority: { enum: AUTHORITIES.keys })),
      verifier_contracts: list(fields(verifier_id: ID, claim_ids: list(ID, 1), dimensions: list(ID, 1),
        authority: { enum: AUTHORITIES.keys }, max_age_ms: POSITIVE, minimum_repeats: POSITIVE,
        normalization_sha256: SHA, normalization_removes_dimensions: { const: false }, contract_sha256: SHA)),
      verifier_results: list(fields(verifier_id: ID, contract_sha256: SHA, observed_at: TEXT,
        status: { enum: %w[pass fail unknown unsupported truncated skipped] }, covered_claim_ids: list(ID, 1),
        covered_dimensions: list(ID, 1), artifact_sha256s: list(SHA, 1), owner_sha256s: list(SHA),
        normalization_sha256: SHA, repeats: POSITIVE, evidence_ids: EVIDENCE)),
      residual_unknown_ids: list(ID),
      contradictions: list(fields(contradiction_id: ID, status: { enum: %w[active resolved] },
        surface_ids: list(ID), claim_ids: list(ID), evidence_ids: list(EVIDENCE_ID, 2))),
      package_proofs: list(fields(proof_id: ID, kind: { enum: PACKAGE_KINDS },
        status: { enum: %w[pass fail unknown unsupported skipped] }, artifact_sha256s: list(SHA, 1), evidence_ids: EVIDENCE)),
      boundaries: list(fields(boundary_id: ID, title: TEXT, required_surface_ids: list(ID, 1),
        required_claim_ids: list(ID, 1), required_package_proof_kinds: list({ enum: PACKAGE_KINDS }, 1),
        allowed_dispositions: list({ enum: %w[external non-goal] }), allowed_unknown_ids: list(ID)))
    ).freeze

    def self.call(name, args)
      require "json_schemer"
      @schema ||= JSONSchemer.schema(fields(coverage: COVERAGE, boundary_id: ID))
      raise Error, "Invalid reconstruction coverage document." unless NAMES.include?(name) && @schema.valid?(args)
      new(args["coverage"], args["boundary_id"]).evaluate
    end

    def initialize(data, boundary)
      @data = data
      rows = Evidence.records(data["evidence_bundle"])
      @evidence = rows.to_h { |row| [row["evidence_id"], row] }
      @heads = rows.unknowns.to_h { |revision| [revision["unknown_id"], revision] }
      @artifacts = unique("artifacts", "artifact_id")
      @surfaces = unique("surfaces", "surface_id")
      @claims = unique("claims", "claim_id")
      @contracts = unique("verifier_contracts", "verifier_id")
      unique("contradictions", "contradiction_id")
      unique("package_proofs", "proof_id")
      @boundary = unique("boundaries", "boundary_id").fetch(boundary) { raise Error, "Unknown reconstruction boundary." }
      @owners = data["owners"].group_by { |row| row["surface_id"] }.transform_values { |group| group.map { |r| r["ownership"] } }
      @artifacts_sha = data["artifacts"].map { |r| r["artifact_sha256"] }.to_set
      @owners_sha = data["owners"].filter_map { |r| r.dig("ownership", "owner_sha256") }.to_set
      @by_claim = Hash.new { |h, key| h[key] = [] }
      validate_references!
      @latest = data["verifier_results"].group_by { |r| r["verifier_id"] }.transform_values do |group|
        by_time = group.group_by { |row| timestamp(row["observed_at"]) }
        time = by_time.keys.max
        [time, by_time[time]]
      end
      @now = (Time.now.to_r * 1000).floor
      @reasons, @cited = [], Set.new
    end

    def evaluate
      claims = @boundary["required_claim_ids"].uniq
      roots = @boundary["required_surface_ids"] + claims.flat_map { |id| @claims.dig(id, "surface_ids") || [] }
      missing = Hash.new { |h, key| h[key] = Set.new }
      scope = reachable(roots, missing)
      scope.each do |id|
        if @surfaces.key?(id)
          @cited.merge(@surfaces[id]["evidence_ids"])
          check_owner(id)
        elsif missing.key?(id)
          missing[id].each { |owner| reason("dependency-surface-missing", owner, "Declared dependency surface is absent: #{id}") }
        else
          reason("surface-missing", id, "Required surface is absent from the authoritative inventory.")
        end
      end
      claims.each { |id| check_claim(id) }
      check_risks(scope, claims.to_set)
      check_packages(artifact_digests(scope))
      @reasons.sort_by! { |item| item.values_at("code", "subject_id") }
      { "boundary_id" => @boundary["boundary_id"], "status" => status,
        "summary" => { "required_surfaces" => scope.size, "required_claims" => claims.size, "reasons" => @reasons.size },
        "reasons" => @reasons, "recommended_probes" => @reasons.map { |item| probe(item) }, "evidence_ids" => @cited.to_a.sort }
    end

    private

    def unique(collection, key)
      items = @data[collection]
      result = items.to_h { |item| [item[key], item] }
      raise Error, "Duplicate reconstruction coverage #{key}." unless result.size == items.size
      result
    end

    def validate_references!
      %w[artifacts surfaces verifier_results contradictions package_proofs].each do |key|
        @data[key].each do |row|
          raise Error, "Missing coverage Evidence." unless row["evidence_ids"].all? { |id| @evidence.key?(id) }
        end
      end
      raise Error, "Unknown residual question." unless @data["residual_unknown_ids"].all? { |id| @heads.key?(id) }
      raise Error, "Missing surface artifact." unless @surfaces.values.all? { |row| @artifacts.key?(row["artifact_id"]) }
      raise Error, "Missing owner surface." unless @owners.keys.all? { |id| @surfaces.key?(id) }
      @claims.each_value do |row|
        raise Error, "Missing claim surface." unless row["surface_ids"].all? { |id| @surfaces.key?(id) }
      end
      @contracts.each_value do |row|
        raise Error, "Invalid verifier contract digest." unless Evidence.digest(row.except("contract_sha256")) == row["contract_sha256"]
        row["claim_ids"].uniq.each do |id|
          raise Error, "Missing verifier claim." unless @claims.key?(id)
          @by_claim[id] << row
        end
      end
      raise Error, "Unknown verifier contract." unless @data["verifier_results"].all? { |row| @contracts.key?(row["verifier_id"]) }
    end

    # Compare fractions as normalized decimal digits, so no precision is lost
    # when observations share a millisecond.
    def timestamp(value)
      match = /\A(\d{4})-(\d\d)-(\d\d)T([01]\d|2[0-3]):([0-5]\d)(?::([0-5]\d)(?:\.(\d+))?)?(Z|[+-](?:[01]\d|2[0-3]):[0-5]\d)\z/.match(value)
      raise Error, "Expected an ISO timestamp with UTC offset." unless match
      date = match.captures.first(3).map(&:to_i)
      raise Error, "Invalid observation date." unless Date.valid_date?(*date, Date::GREGORIAN)
      time = Time.new(*date, match[4].to_i, match[5].to_i, match[6].to_i, match[8])
      [time.to_i, match[7].to_s.sub(/0+\z/, "")]
    end

    def instant(milliseconds)
      seconds, remainder = milliseconds.to_i.divmod(1000)
      [seconds, ("%03d" % remainder).sub(/0+\z/, "")]
    end

    def reachable(roots, missing = nil)
      seen = roots.to_set
      queue = seen.to_a
      queue.each do |id|
        next unless (surface = @surfaces[id])
        surface["dependency_surface_ids"].each do |child|
          missing[child] << id if missing && !@surfaces.key?(child)
          queue << child if seen.add?(child)
        end
      end
      seen
    end

    def check_owner(id)
      rows = @owners[id]
      return reason("owner-missing", id, "Required surface has no reconstructed owner or explicit disposition.") unless rows
      return reason("owner-duplicate", id, "Required surface has conflicting ownership declarations.") unless rows.one?
      owner = rows.first
      disposition = owner["disposition"]
      if disposition != "implemented"
        unless @boundary["allowed_dispositions"].include?(disposition)
          reason("disposition-not-allowed", id, "#{disposition} is not allowed by this completion boundary.")
        end
        return
      end
      reason("owner-path-missing", id, "Declared owner path is missing.") if owner["path_state"] == "missing"
      reason("owner-path-unknown", id, "Declared owner path has not been checked.") if owner["path_state"] == "unknown"
      reason("owner-undistributed", id, "Declared owner is absent from the distributable.") if owner["package_state"] == "missing"
      reason("owner-distribution-unknown", id, "Owner distribution state is unknown.") if owner["package_state"] == "unknown"
      reason("authority-routing-detected", id, "Reconstructed owner routes into the authority.") if owner["authority_route"] == "detected"
      reason("authority-routing-unknown", id, "Authority independence has not been established.") if owner["authority_route"] == "unknown"
    end

    def check_claim(id)
      claim = @claims[id]
      return reason("claim-missing", id, "Required finite claim is absent.") unless claim
      contracts = @by_claim[id]
      return reason("verifier-missing", id, "No verifier contract covers this claim.") if contracts.empty?
      return reason("verifier-duplicate", id, "Multiple verifier contracts claim primary coverage.") unless contracts.one?
      contract = contracts.first
      time, latest = @latest[contract["verifier_id"]]
      return reason("verifier-result-missing", id, "Verifier has no recorded result.") unless latest
      latest.each { |r| @cited.merge(r["evidence_ids"]) }
      assessments = latest.map do |row|
        row.except("observed_at", "evidence_ids").transform_values { |value| value.is_a?(Array) ? value.uniq.sort : value }
      end
      unless assessments.uniq.one?
        return reason("verifier-result-ambiguous", id, "Latest verifier observations have conflicting assessment content.")
      end
      authority = contract["authority"]
      row = latest.find { |r| comparable?(r, authority) }
      unless row
        return reason("verifier-result-incompatible", id, "Latest verifier observation has no cited Evidence with comparable #{authority} authority and confidence.")
      end
      unless matches?(claim, contract, row)
        return reason("verifier-result-incompatible", id,
          "Latest verifier result does not match current artifacts, owners, dimensions, authority, normalization, repeats, or contract.")
      end
      if (time <=> instant(@now)).positive? || (time <=> instant(@now - contract["max_age_ms"])).negative?
        reason("verifier-result-stale", id, "Latest compatible verifier result is stale.")
      elsif row["status"] == "fail"
        reason("verifier-failed", id, "Latest compatible verifier result failed.")
      elsif row["status"] != "pass"
        reason("verifier-unknown", id, "Latest compatible verifier result is #{row["status"]}.")
      end
    end

    def matches?(claim, contract, row)
      scope = reachable(claim["surface_ids"])
      artifacts = row["artifact_sha256s"].to_set
      owners = row["owner_sha256s"].to_set
      required_owners = scope.flat_map { |id| @owners.fetch(id, []).filter_map { |owner| owner["owner_sha256"] } }
      row["contract_sha256"] == contract["contract_sha256"] && row["normalization_sha256"] == contract["normalization_sha256"] &&
        row["repeats"] >= contract["minimum_repeats"] && claim["required_authority"] == contract["authority"] &&
        row["covered_claim_ids"].include?(claim["claim_id"]) && (row["covered_claim_ids"] - contract["claim_ids"]).empty? &&
        (claim["required_dimensions"] - row["covered_dimensions"]).empty? && (row["covered_dimensions"] - contract["dimensions"]).empty? &&
        artifacts.subset?(@artifacts_sha) && artifact_digests(scope).subset?(artifacts) &&
        owners.subset?(@owners_sha) && required_owners.to_set.subset?(owners)
    end

    def artifact_digests(scope)
      scope.filter_map { |id| @artifacts.dig(@surfaces.dig(id, "artifact_id"), "artifact_sha256") }.to_set
    end

    def comparable?(row, required)
      row["evidence_ids"].any? do |id|
        evidence = @evidence.fetch(id)
        AUTHORITIES.fetch(required).include?(evidence["authority"]) &&
          (evidence["confidence"] == "observed" || (required == "shipped-artifact" && evidence["confidence"] == "derived"))
      end
    end

    def check_risks(scope, claims)
      allowed = @boundary["allowed_unknown_ids"].to_set
      @data["residual_unknown_ids"].uniq.each do |id|
        head = @heads.fetch(id)
        next if allowed.include?(id) || head["status"] == "resolved"
        %w[supporting_evidence_ids contradicting_evidence_ids mutation_evidence_ids].each { |key| @cited.merge(head[key]) }
        reason("active-unknown", id, "Active residual unknown is not permitted by the completion boundary.")
      end
      @data["contradictions"].each do |row|
        next unless row["status"] == "active"
        next unless row["surface_ids"].any?(scope) || row["claim_ids"].any?(claims)
        @cited.merge(row["evidence_ids"])
        reason("active-contradiction", row["contradiction_id"], "Active contradiction affects the completion boundary.")
      end
    end

    def check_packages(digests)
      groups = @data["package_proofs"].group_by { |r| r["kind"] }
      @boundary["required_package_proof_kinds"].each do |kind|
        proofs = groups.fetch(kind, [])
        shipped = %w[package-contents authority-independence].include?(kind)
        applicable = proofs.select do |row|
          digests.subset?(row["artifact_sha256s"].to_set) &&
            (comparable?(row, "live-observation") || (shipped && comparable?(row, "shipped-artifact")))
        end
        (applicable.empty? ? proofs : applicable).each { |row| @cited.merge(row["evidence_ids"]) }
        if proofs.empty?
          reason("package-proof-missing", kind, "Required package or integration proof is missing.")
        elsif applicable.any? { |row| row["status"] == "fail" }
          reason("package-proof-failed", kind, "Required package or integration proof failed; all applicable outcomes are retained.")
        elsif applicable.empty? || applicable.any? { |row| row["status"] != "pass" }
          reason("package-proof-unknown", kind, "Required package or integration proof has unresolved or unqualified outcomes.")
        end
      end
    end

    def reason(code, id, detail)
      @reasons << { "code" => code, "subject_id" => id, "detail" => detail }
    end

    def status
      return "ready" if @reasons.empty?
      codes = @reasons.map { |r| r["code"] }
      return "failed" if codes.intersect?(FAILED)
      codes.intersect?(UNKNOWN) ? "unknown" : "partial"
    end

    def probe(reason)
      operation = case reason["code"]
      when /\A(owner-|authority-routing)/ then "reconcile_reconstruction_owner"
      when /\Averifier-/ then "run_reconstruction_verifier"
      when /\Apackage-proof/ then "verify_reconstruction_package"
      when "active-contradiction" then "resolve_contradiction"
      when "active-unknown" then "probe_residual_unknown"
      else "update_authoritative_inventory"
      end
      { "operation" => operation, "subject_id" => reason["subject_id"], "rationale" => reason["detail"] }
    end
  end
end
