module Rea
  class Discovery
    FILTERS = %w[evidence_id operation target_sha256 analysis_profile_digest procedure_address].freeze
    COUNTS = %w[omitted_operations_lower_bound known_omitted_inputs known_omitted_edges].freeze
    RECORD_LIMITS = [
      "Selected records are retained historical observations; they do not establish current live provider or database state.",
      "A record selection is not an Evidence bundle: it omits manifests and residual unknowns and cannot be imported. Use export_evidence_bundle for a portable bundle."
    ].freeze

    def self.call(records, detail: "complete", unknowns: nil, **options)
      unknowns ||= records.respond_to?(:unknowns) ? records.unknowns : []
      if detail == "complete"
        raise Error, "Filters and paging require summary, records or links." unless options.empty?
        return Evidence.bundle(records, unknowns)
      end
      new(records, options.delete(:filters) { {} }, unknowns.size).project(detail, **options)
    end

    def initialize(records, filters, revisions)
      raise Error, "Invalid evidence filters." unless valid_filters?(filters)
      @index = records.to_h { |record| [record["evidence_id"], record] }
      @matches = records.select { |r| filters.all? { |field, value| field_value(r, field) == value } }
                        .sort_by { |r| r["evidence_id"] }
      @revisions = revisions
      @counts = { "filters" => filters, "total_retained_records" => records.size, "matching_records" => @matches.size }
    end

    def project(detail, offset: nil, limit: nil, **options)
      raise Error, "Link selectors require links detail." if detail != "links" && options.any?
      paged = !offset.nil? || !limit.nil?
      @offset = offset.nil? ? 0 : offset
      @limit = limit.nil? ? (detail == "records" ? 8 : 64) : limit
      unless @offset.is_a?(Integer) && @offset.between?(0, 2**53 - 1) && @limit.is_a?(Integer) && @limit.between?(1, 2**53 - 1)
        raise Error, "Choose a non-negative offset and a positive limit."
      end
      case detail
      when "summary" then summary(paged)
      when "records" then selection
      when "links" then links(**options)
      else raise Error, "Use complete, summary, records or links."
      end
    end

    private

    def valid_filters?(filters)
      return false unless filters.is_a?(Hash) && (filters.keys - FILTERS).empty?
      filters.all? do |field, value|
        next false unless value.is_a?(String) && !value.empty?
        case field
        when "evidence_id" then Evidence::ID.match?(value)
        when "target_sha256", "analysis_profile_digest" then Evidence::SHA.match?(value)
        else true
        end
      end
    end

    def field_value(row, key)
      case key
      when "target_sha256" then row.dig("subject", "identity", "sha256")
      when "analysis_profile_digest" then row.dig("analysis_profile", "digest")
      when "procedure_address" then native_summary(row)["procedure_address"]
      else row[key]
      end
    end

    def page(total)
      following = @offset + @limit
      { "offset" => @offset, "limit" => @limit, "next_offset" => following < total ? following : nil }
    end

    def selection
      records = @matches.slice(@offset, @limit) || []
      missing = records.flat_map { |r| r["evidence_links"] }.reject { |id| @index.key?(id) }
      @counts.merge(page(@matches.size), "kind" => "evidence-record-selection", "records" => records,
        "missing_evidence_links" => missing.uniq.sort, "limitations" => RECORD_LIMITS)
    end

    def summary(paged)
      direct = missing = 0
      @matches.each do |row|
        unique = row["evidence_links"].uniq
        direct += unique.size
        missing += unique.count { |id| !@index.key?(id) }
      end
      records = paged ? @matches.slice(@offset, @limit) || [] : @matches
      rows = records.map do |row|
        row.slice("evidence_id", "subject", "provider", "operation", "confidence", "authority").merge(
          "analysis_profile_digest" => row.dig("analysis_profile", "digest"), "retention" => "complete-record",
          "limitation_count" => row["limitations"].size, "native_dossier" => native_summary(row))
      end
      result = @counts.merge("kind" => "evidence-bundle-summary", "unknown_revisions" => @revisions,
        "direct_links" => direct, "missing_direct_links" => missing, "records" => rows)
      result["page"] = page(@matches.size) if paged
      result
    end

    def native_summary(row)
      return { "available" => false, "reason" => "different-operation" } unless row["operation"] == "analyze_function"
      data = row["normalized_result"]
      procedure = data["procedure"] if data.is_a?(Hash)
      unless procedure.is_a?(Hash) && procedure["address"].is_a?(String) && (procedure["name"].nil? || procedure["name"].is_a?(String))
        return { "available" => false, "reason" => "not-recorded-or-incompatible" }
      end
      { "available" => true, "procedure_address" => procedure["address"], "procedure_name" => procedure["name"],
        "value_flow" => flow_summary(data["native_value_flow"]) }
    end

    def flow_summary(flow)
      return { "status" => "not-recorded" } if flow.nil?
      if flow.is_a?(Hash)
        if flow["available"] == false && flow["reason"].is_a?(String) && !flow["reason"].empty?
          return { "status" => "unavailable", "reason" => flow["reason"] }
        end
        if flow["available"] == true && [true, false].include?(flow["truncated"]) &&
            COUNTS.all? { |key| flow[key].is_a?(Integer) && flow[key] >= 0 }
          return flow.slice("truncated", *COUNTS).merge("status" => "observed")
        end
      end
      { "status" => "unknown", "reason" => "Value-flow metadata has an incompatible representation." }
    end

    def sources(closure)
      return @matches unless closure
      examined = @matches.to_h { |row| [row["evidence_id"], row] }
      queue = @matches.dup
      queue.each do |row|
        row["evidence_links"].each do |id|
          next if examined.key?(id) || !@index.key?(id)
          queue << (examined[id] = @index[id])
        end
      end
      examined.sort.map(&:last)
    end

    def links(traversal: "direct", linked_evidence_id: nil, link_status: nil)
      link_status ||= linked_evidence_id ? "all" : "missing"
      unless %w[direct retained-closure].include?(traversal) && %w[missing retained all].include?(link_status) &&
          (linked_evidence_id.nil? || (linked_evidence_id.is_a?(String) && Evidence::ID.match?(linked_evidence_id)))
        raise Error, "Invalid evidence link selector."
      end
      examined = sources(traversal == "retained-closure")
      counts = { "total" => 0, "retained" => 0, "missing" => 0 }
      closure = "complete" if traversal == "retained-closure" && examined.any?
      matching = 0
      rows = []
      examined.each do |record|
        record["evidence_links"].uniq.sort.each do |id|
          status = @index.key?(id) ? "retained" : "missing"
          closure = "incomplete" if closure && status == "missing"
          next if linked_evidence_id && id != linked_evidence_id
          counts["total"] += 1
          counts[status] += 1
          next unless link_status == "all" || link_status == status
          if matching >= @offset && rows.size < @limit
            rows << { "evidence_id" => record["evidence_id"], "linked_evidence_id" => id, "status" => status }
          end
          matching += 1
        end
      end
      limits = ["Link status is membership in this session or bundle: missing means absent here, not nonexistent, and neither status describes analysis coverage or a record's meaning."]
      result = @counts.merge(page(matching), "kind" => "evidence-link-inspection", "traversal" => traversal,
        "link_status" => link_status, "examined_records" => examined.size, "links" => counts, "retained_closure" => closure,
        "matching_links" => matching, "rows" => rows, "limitations" => limits)
      if linked_evidence_id
        result["linked_evidence_id"] = linked_evidence_id
        limits << "Referrers are direct citations from the examined retained records only; zero matches does not establish absence elsewhere or validate a conclusion."
      end
      result
    end
  end
end
