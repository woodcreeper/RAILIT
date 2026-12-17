module Rea
  module Discovery
    extend self

    def call(records, detail: "complete", filters: {}, offset: nil, limit: nil, linked_evidence_id: nil)
      return Evidence.bundle(records) if detail == "complete" && filters == {} && !offset && !limit && !linked_evidence_id
      raise Error, "Use summary, records or links to select evidence." unless %w[summary records links].include?(detail)
      raise Error, "linked_evidence_id requires links detail." if linked_evidence_id && detail != "links"
      unless filters.is_a?(Hash) && (filters.keys - %w[evidence_id operation target_sha256]).empty?
        raise Error, "Filter by evidence_id, operation or target_sha256."
      end
      ids = records.to_h { |r| [r["evidence_id"], true] }
      selected = records.select do |row|
        facts = row.slice("evidence_id", "operation").merge("target_sha256" => row.dig("subject", "identity", "sha256"))
        filters.all? { |k, value| facts[k] == value } && (!linked_evidence_id || row["evidence_links"].include?(linked_evidence_id))
      end.sort_by { |r| r["evidence_id"] }
      links = selected.flat_map { |row| row["evidence_links"] }
      result = {
        "kind" => "evidence-bundle-#{detail}", "filters" => filters, "total_retained_records" => records.size,
        "matching_records" => selected.size, "unknown_revisions" => 0,
        "direct_links" => links.size, "missing_direct_links" => links.count { |id| !ids.key?(id) }
      }
      if offset || limit
        offset ||= 0
        limit ||= 64
        raise Error, "Invalid page." unless offset.is_a?(Integer) && offset.between?(0, selected.size) && limit.is_a?(Integer) && limit.positive?
        following = offset + limit
        result["page"] = { "offset" => offset, "limit" => limit, "next_offset" => following < selected.size ? following : nil }
        selected = selected.slice(offset, [selected.size, limit].min)
      end
      result["records"] = selected.map do |row|
        case detail
        when "records" then row
        when "links" then row.slice("evidence_id", "evidence_links")
        when "summary"
          row.slice("evidence_id", "subject", "provider", "operation", "confidence", "authority").merge(
            "retention" => "complete-record", "limitation_count" => row["limitations"].size)
        end
      end
      result
    end
  end
end
