module Rea
  class Changes
    PROVIDER = { "id" => "rea-changed-behavior", "name" => "REA changed behavior investigation", "version" => "1" }.freeze
    STATUSES = %w[added removed changed unknown contradiction truncated].freeze

    def initialize(records)
      @records = records
      @links, @findings, @limits = [], [], []
    end

    def call(comparisons)
      ids = comparisons.map { |item| item.fetch("evidence_id") }
      raise Error, "Duplicate comparison." if ids.uniq.length != ids.length
      comparisons.each do |item|
        raise Error, "Choose artifact comparisons." unless item["operation"] == "compare_artifacts"
        @links << item["evidence_id"]
        @links.concat(item["evidence_links"])
        @limits.concat(item["limitations"])
        collect(item)
      end
      @limits << "No process comparison Evidence was supplied."
      @limits << "Static differences are behavior candidates, not runtime observations."
      @findings.sort_by! { |row| row.values_at("scope", "dimension", "source_comparison_id") }
      counts = @findings.map { |row| row["classification"] }.tally
      summary = { "observed_changes" => 0, "static_candidates" => counts.fetch("derived_relationship", 0),
        "contradictions" => counts.fetch("contradiction", 0), "unresolved" => counts.fetch("unresolved_branch", 0) }
      result = { "behavior_status" => "unknown", "summary" => summary, "findings" => { "items" => @findings },
        "evidence_links" => @links.uniq.sort, "limitations" => @limits.uniq.sort }
      Evidence.create(Families::SUBJECT, "find_changed_behavior", result, parameters: { "comparison_evidence_ids" => ids },
        provider: PROVIDER, predicate_type: "rea.changed-behavior", authority: "analyst-inference",
        links: closure(comparisons), limitations: result["limitations"])
    end

    private

    def collect(record)
      data = record.fetch("normalized_result")
      if record["provider"] == Evidence::PROVIDER && record["predicate_type"] == "rea.analysis"
        ids = data.values_at("left", "right")
        sources = ids.map { |id| @records.fetch(id) { raise Error, "Retain both compared inventories." } }
        unless ids == record["evidence_links"] && Views.compare(*sources)["evidence_id"] == record["evidence_id"]
          raise Error, "Comparison differs from retained source inventories."
        end
        data.fetch("rows").each { |row| finding(record, row.fetch("logical_path"), row.fetch("status"), ids) }
      elsif record["provider"] == Families::PROVIDER && record["predicate_type"] == "rea.artifact-comparison"
        %w[left right].each do |side|
          sources = record["parameters"].fetch("#{side}_evidence_ids")
          unless sources.is_a?(Array) && sources.any? && (sources - record["evidence_links"]).empty?
            raise Error, "Comparison must reference both selected inputs."
          end
          sources.each do |id|
            inventory = Views.inventory(@records.fetch(id))
            unless inventory && inventory.dig("manifest", "manifest_id") == data.fetch("#{side}_manifest_id")
              raise Error, "Comparison source manifest mismatch."
            end
          end
        end
        changes = data.fetch("changes")
        changes.each { |row| finding(record, row.fetch("logical_path"), row.fetch("classification"), row.fetch("evidence_links")) }
        if %w[unknown truncated].include?(data["status"]) && changes.none? { |row| row["classification"] == "unknown" }
          finding(record, "coverage", data["status"], record["evidence_links"])
        end
      else
        raise Error, "Unrecognized comparison provider."
      end
    end

    def finding(record, path, status, links)
      unless STATUSES.include?(status) && path.is_a?(String) && links.is_a?(Array) && (links - record["evidence_links"]).empty?
        raise Error, "Invalid change observation."
      end
      raise Error, "Too many findings." if @findings.size >= 65_536
      classification = case status
      when "unknown", "truncated" then "unresolved_branch"
      when "contradiction" then "contradiction"
      else "derived_relationship"
      end
      @findings << { "dimension" => "artifact:#{path}", "source_comparison_id" => record["evidence_id"],
        "scope" => "static_candidate", "status" => status, "classification" => classification,
        "evidence_links" => (links | [record["evidence_id"]]).sort, "limitations" => record["limitations"].uniq.sort }
    end

    def closure(comparisons)
      records = @records.merge(comparisons.to_h { |r| [r["evidence_id"], r] })
      seen = Set.new
      queue = @links.dup
      queue.each do |id|
        next unless seen.add?(id)
        row = records.fetch(id) { raise Error, "Missing linked source. Import the complete comparison bundle." }
        queue.concat(row["evidence_links"])
      end
      seen.to_a.sort
    end
  end
end
