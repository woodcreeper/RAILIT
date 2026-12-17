module Rea
  class Inspection
    # These strings participate in the upstream evidence digests.
    LIMITATION = "Inspection derives bounded static hypotheses and next probes; it does not execute the artifact or claim format-specific semantics."
    JAVASCRIPT = %w[asar javascript-bundle].freeze
    PROBES = {
      "javascript-bundle" => ["analyze_javascript_application", "Recover bounded JavaScript modules, source maps, Electron boundaries, and application relationships.", "ast-static-analysis"],
      "sqlite" => ["inspect_sqlite_database", "Read the schema, tables and rows from a read-only snapshot of the database."],
      "plist" => ["inspect_plist", "Parse property-list values without executing the artifact."],
      "vsix" => ["inspect_vsix_package", "Decode the VS Code extension manifests, activation events and native members without installing or running the extension."]
    }.freeze

    def initialize(inventory)
      @inventory = inventory
      @id = inventory.fetch("evidence_id")
      @graph = inventory.fetch("normalized_result")
      @manifest = @graph.fetch("manifest")
      @format = @manifest.fetch("root_format")
    end

    def evidence(path:, integrity_policy:, parameters: nil)
      parameters ||= { "input_path" => path, "integrity_policy" => integrity_policy }.compact
      result = inspection
      record = Evidence.create(@inventory["subject"], "inspect_artifact", result,
        provider: Inventory::PROVIDER, confidence: "observed", parameters: parameters,
        limitations: result["limitations"], links: [@id])
      record["caller_input_path"] = path if path
      record
    end

    private

    def inspection
      step = { "operation" => "inventory_artifact", "evidence_id" => @id }
      step["substep_id"] = "ais_#{Evidence.digest(step)}"
      observation = { "kind" => "root-manifest", "subject" => @manifest["root_artifact_id"], "value" => @manifest, "evidence_id" => @id }
      observation["observation_id"] = "aio_#{Evidence.digest(observation)}"
      probes = next_probes
      result = {
        "subject" => @manifest.slice("manifest_id", "root_artifact_id", "root_sha256", "root_format"),
        "substeps" => [step.merge("status" => "completed", "evidence" => @inventory)],
        "observations" => [observation], "hypotheses" => hypotheses, "contradictions" => [],
        "unexplored_branches" => probes.map { |probe| branch(probe) }, "next_probes" => probes,
        "coverage" => { "status" => "complete-within-substeps", "substeps_completed" => 1 },
        "evidence_links" => [@id], "limitations" => (@graph["limitations"] | [LIMITATION]).sort
      }
      %w[observations hypotheses unexplored_branches next_probes].each do |key|
        result["coverage"]["#{key}_retained"] = result[key].size
        result["coverage"]["#{key}_omitted"] = 0
      end
      result["inspection_id"] = "ai_#{Evidence.digest(result)}"
      result
    end

    def hypotheses
      statement = case @format
      when *JAVASCRIPT then "The artifact may contain a recoverable JavaScript application graph."
      when "pe" then "The PE artifact may contain managed CLI metadata or native code; inventory bytes alone do not distinguish them."
      else return []
      end
      hypothesis = { "statement" => statement, "confidence" => "low", "basis_evidence_ids" => [@id],
        "limitation" => "Format classification proposes a bounded follow-up; it is not semantic proof." }
      [hypothesis.merge("hypothesis_id" => "aih_#{Evidence.digest(hypothesis)}")]
    end

    def next_probes
      formats = case @format
      when "directory" then %w[asar javascript-bundle plist] & @graph["occurrences"].map { |r| r["artifact_format"] }
      when "zip"
        @graph["occurrences"].any? { |r| r["entry_kind"] == "file" && r["logical_path"] == "extension.vsixmanifest" } ? ["vsix"] : []
      else [@format]
      end
      formats.filter_map do |format|
        operation, rationale, authority = PROBES[format == "asar" ? "javascript-bundle" : format]
        next unless operation
        { "operation" => operation, "rationale" => rationale, "authority" => authority || "artifact-bytes" }
      end.uniq
    end

    def branch(probe)
      row = { "reason" => "format-specific-analysis-required", "next_probe" => probe, "evidence_id" => @id,
        "detail" => "#{probe['operation']} was not run by provider-neutral artifact inspection." }
      row.merge("branch_id" => "aib_#{Evidence.digest(row)}")
    end
  end
end
