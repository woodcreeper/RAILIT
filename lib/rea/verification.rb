# frozen_string_literal: true

module Rea
  # Replay structural comparisons from retained JSON. A source path is display
  # metadata and is never opened, even for an incomplete observation.
  class Verification
    NAMES = %w[verify_reconstruction].freeze
    PROVIDER = { "id" => "rea-reconstruction-verifier", "name" => "REA reconstruction verifier", "version" => "1" }.freeze
    PROFILE = { "provider" => PROVIDER, "parameters" => { "workflow_revision" => 2 } }
    PROFILE["digest"] = Evidence.digest(PROFILE)
    PROFILE.freeze
    CLAIM = Reconstruction.fields(claim_id: { type: "string", pattern: "^[A-Za-z][A-Za-z0-9._-]*$" },
      title: Unknowns::TEXT, kind: { const: "structural-artifact" }, dimension: { const: "overall" },
      comparison_evidence_id: Unknowns::RECORD)
    SPECIFICATION = Reconstruction.fields(name: Unknowns::TEXT, claims: Reconstruction.list(CLAIM, 1))
    DEFAULT_PROBE = { "operation" => "inspect_artifact", "rationale" => "Capture complete artifact inventories under equal limits." }.freeze
    LIMITS = ["Pass means every declared claim passed; it does not establish global implementation equivalence."].freeze

    def self.call(name, args)
      require "json_schemer"
      @schema ||= JSONSchemer.schema(SPECIFICATION)
      unless NAMES.include?(name) && args.is_a?(Hash) && args.keys.sort == %w[evidence_bundle specification] &&
          @schema.valid?(args["specification"]) && args["evidence_bundle"].is_a?(Hash) && args["evidence_bundle"].key?("records")
        raise Error, "Expected a structural-artifact specification and an evidence bundle."
      end
      new(args["specification"], Evidence.records(args["evidence_bundle"])).record
    rescue KeyError, TypeError, NoMethodError
      raise Error, "Invalid comparison or source evidence."
    end

    def self.question(record)
      result = record.fetch("normalized_result")
      return unless result["status"] == "unknown"
      id = record.fetch("evidence_id")
      { "question" => "Does the reconstruction satisfy every declared claim? (Evidence #{id})",
        "domain" => "reconstruction-verification", "severity" => "high", "required_confidence" => "derived",
        "supporting_evidence_ids" => [id], "recommended_probes" => result["recommended_probes"].map { |p| p.slice("operation", "rationale") } }
    end

    def initialize(specification, rows)
      @records = rows.to_h { |r| [r["evidence_id"], r] }
      @active = rows.unknowns.to_h { |r| [r["unknown_id"], r] }.reject { |_, r| r["status"] == "resolved" }
      @claim_ids = specification["claims"].map { |c| c["claim_id"] }
      @claims = specification["claims"].map do |claim|
        raise Error, "Invalid claim ID." unless /\A[A-Za-z][A-Za-z0-9._-]*\z/.match?(claim["claim_id"])
        claim.merge("title" => trim(claim["title"]))
      end.sort_by { |c| c["claim_id"] }
      unless @claim_ids.uniq.size == @claims.size && @claims.uniq { |c| c["comparison_evidence_id"] }.size == @claims.size
        raise Error, "Claim IDs and comparison selectors must be unique."
      end
      @digest = Evidence.digest("name" => trim(specification["name"]), "claims" => @claims)
      @inventories = {}
    end

    def record
      items = @claims.map { |claim| evaluate(claim) }
      counts = items.map { |row| row["status"] }.tally
      status = counts.key?("fail") ? "fail" : counts.key?("unknown") ? "unknown" : "pass"
      links = items.flat_map { |r| r["evidence_links"] }.uniq.sort
      summary = { "total" => items.size, "passed" => counts.fetch("pass", 0), "failed" => counts.fetch("fail", 0),
        "unknown" => counts.fetch("unknown", 0), "behavioral" => 0, "structural" => items.size, "visual" => 0 }
      result = { "status" => status, "specification_sha256" => @digest, "summary" => summary, "claims" => { "items" => items },
        "recommended_probes" => probes(items), "evidence_links" => links, "limitations" => LIMITS }
      Evidence.create(Families::SUBJECT, "verify_reconstruction", result, provider: PROVIDER, analysis_profile: PROFILE,
        parameters: { "specification_sha256" => @digest, "claim_ids" => @claim_ids }, predicate_type: "rea.reconstruction-verification",
        authority: "analyst-inference", limitations: LIMITS, links: closure(links))
    end

    private

    def trim(text)
      value = text.gsub(/\A[[:space:]\uFEFF]+|[[:space:]\uFEFF]+\z/, "")
      raise Error, "Names and titles cannot be blank." if value.empty?
      value
    end

    def evaluate(claim)
      id = claim["comparison_evidence_id"]
      comparison = @records.fetch(id) { raise Error, "Missing comparison Evidence #{id}." }
      left, right = sides(comparison)
      ids = left | right
      raise Error, "Comparison source links disagree." unless ids.sort == comparison["evidence_links"].uniq.sort
      sources = ids.map { |key| @records.fetch(key) { raise Error, "Missing source Evidence #{key}." } }
      blockers = []
      if left.intersect?(right)
        blockers << "A source observation appears on both comparison sides; independent original and reconstruction observations are unavailable."
      end
      unless sources.all? { |r| r["authority"] == "shipped-artifact" && r["confidence"] == "observed" }
        blockers << "Source Evidence lacks qualifying shipped-artifact authority."
      end
      observed = replay(comparison, left, right, blockers)
      links = (ids | [id]).sort
      unknowns = relevant(id, links)
      status = if blockers.any? || %w[unknown truncated].include?(observed) then "unknown"
               elsif observed != "unchanged" then "fail"
               elsif unknowns.any? then "unknown"
               else "pass"
               end
      limits = comparison["limitations"] | blockers | unknowns.map { |key| "Residual unknown: #{@active[key]['question']}" }
      claim.except("title").merge("status" => status, "observed_status" => observed, "left_evidence_ids" => left,
        "right_evidence_ids" => right, "evidence_links" => links, "unknown_ids" => unknowns, "limitations" => limits.sort)
    end

    def sides(record)
      data = record["normalized_result"]
      unless record["operation"] == "compare_artifacts" && data.is_a?(Hash) && record["confidence"] == "derived"
        raise Error, "Expected artifact comparison Evidence."
      end
      return [[data.fetch("left")], [data.fetch("right")]] if record["provider"] == Evidence::PROVIDER
      unless record["provider"] == Families::PROVIDER && record["predicate_type"] == "rea.artifact-comparison" &&
          record["authority"] == "analyst-inference" && record["subject"] == Families::SUBJECT
        raise Error, "Comparison Evidence identity or authority disagrees."
      end
      parameters = record["parameters"]
      %w[left right].map do |side|
        single = parameters["#{side}_evidence_id"]
        ids = parameters.fetch("#{side}_evidence_ids") { [single].compact }
        unless ids.is_a?(Array) && ids.any? && ids.uniq == ids && (!single || ids == [single])
          raise Error, "Invalid comparison sources."
        end
        ids
      end
    end

    def inventory(id)
      @inventories[id] ||= begin
        source = @records.fetch(id)
        unless source["predicate_type"] == "rea.analysis" && source["provider"] == Inventory::PROVIDER &&
            %w[inventory_artifact inspect_artifact].include?(source["operation"])
          raise Error, "Unexpected source observation type."
        end
        if source["operation"] == "inspect_artifact"
          step = source.fetch("normalized_result").fetch("substeps").find { |s| s["operation"] == "inventory_artifact" }
          nested = Evidence.verify!(step.fetch("evidence"))
          unless nested["operation"] == "inventory_artifact" && source["evidence_links"].include?(nested["evidence_id"]) &&
              nested["subject"]["identity"] == source["subject"]["identity"] && nested["provider"] == Inventory::PROVIDER
            raise Error, "Inspection does not link its source inventory."
          end
        end
        graph = Inventory.validate!(Views.inventory(source))
        if source.dig("subject", "identity", "sha256") != graph.dig("manifest", "root_sha256")
          raise Error, "Source identity differs from inventory."
        end
        graph
      end
    end

    def replay(record, left, right, blockers)
      native = record["provider"] == Evidence::PROVIDER
      data = record["normalized_result"]
      graphs = [left, right].map.with_index do |ids, index|
        values = ids.map { |id| inventory(id) }
        expected = native ? values.first.dig("manifest", "manifest_id") : data.fetch(index.zero? ? "left_manifest_id" : "right_manifest_id")
        unless values.all? { |g| g.dig("manifest", "manifest_id") == expected && g["coverage"] == values.first["coverage"] }
          raise Error, "Artifact comparison manifest identities disagree with its sources."
        end
        values.first
      end
      observed = data.fetch("status") unless native
      if !native && !(Changes::STATUSES + ["unchanged"]).include?(observed)
        raise Error, "Invalid artifact comparison status."
      end
      return observed if %w[unknown truncated].include?(observed)
      unless graphs.all? { |graph| complete?(graph) } && graphs.first["coverage"] == graphs.last["coverage"]
        blockers << "Artifact inventories do not establish complete, comparable coverage."
        return observed || "unknown"
      end
      actual = Views.compare(@records[left.first], @records[right.first])
      if native && actual["evidence_id"] != record["evidence_id"]
        raise Error, "Comparison differs from retained inventories."
      end
      unchanged = graphs.first["manifest"] == graphs.last["manifest"]
      changed = actual.dig("normalized_result", "rows").any? || graphs.first.dig("manifest", "root_sha256") != graphs.last.dig("manifest", "root_sha256")
      observed ||= actual.dig("normalized_result", "rows").empty? ? "unchanged" : "changed"
      if !native && observed == "unchanged"
        counts = data.fetch("summary")
        unless data.fetch("changes") == [] && data.fetch("integrity_mismatch_evidence_ids", []) == [] &&
            counts["unchanged"] == graphs.first["occurrences"].size &&
            %w[added removed changed unknown contradiction].all? { |k| counts[k] == 0 }
          raise Error, "Unchanged comparison contains changes."
        end
      end
      unless (observed == "unchanged" && unchanged) || (observed == "changed" && changed)
        blockers << "Artifact source inventories do not corroborate the claimed comparison status."
      end
      observed
    end

    def complete?(graph)
      scope = graph.dig("coverage", "scope")
      entries = graph["occurrences"]
      nodes = graph["nodes"].to_set { |node| node["artifact_id"] }
      graph.dig("coverage", "status") == "complete" && graph["integrity_contradictions"].empty? &&
        (!graph.key?("root_digest") || graph.dig("root_digest", "status") == "complete") &&
        (scope == "container-entries" || (scope == "root" && entries.one?)) &&
        entries.count { |row| row["logical_path"] == "." && row["artifact_id"] == graph.dig("manifest", "root_artifact_id") } == 1 &&
        entries.all? { |row| nodes.include?(row["artifact_id"]) && row["hash_status"] == "verified" && row["relationship_coverage"] == "complete" }
    end

    def relevant(comparison, links)
      ids = Set.new
      @active.each do |id, question|
        scope = question["comparison_conclusion_scope"]
        next if scope && scope["comparison_evidence_id"] != comparison
        ids.add(id) if %w[supporting_evidence_ids contradicting_evidence_ids].any? { |field| question[field].intersect?(links) }
      end
      queue = ids.to_a
      queue.each do |id|
        @active[id]["relationships"].each do |relation|
          next if relation["type"] == "related-to"
          key = relation["unknown_id"]
          queue << key if @active.key?(key) && ids.add?(key)
        end
      end
      ids.to_a.sort
    end

    def probes(items)
      groups = {}
      items.each do |row|
        next unless row["status"] == "unknown"
        options = row["unknown_ids"].flat_map { |id| @active[id]["recommended_probes"] }
        options = [DEFAULT_PROBE] if options.empty?
        options.each do |probe|
          key = JSON.generate(probe.values_at("operation", "rationale"))
          item = groups[key] ||= probe.merge("claim_ids" => [], "unknown_ids" => [])
          item["claim_ids"] |= [row["claim_id"]]
          item["unknown_ids"] = (item["unknown_ids"] | row["unknown_ids"]).sort
        end
      end
      groups.sort.map(&:last)
    end

    def closure(links)
      queue = links.dup
      seen = Set.new
      queue.each do |id|
        next unless seen.add?(id)
        queue.concat(@records.fetch(id) { raise Error, "Missing linked Evidence #{id}." }["evidence_links"])
      end
      seen.to_a.sort
    end
  end
end
