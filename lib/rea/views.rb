module Rea
  module Views
    extend self
    VIEW_PROVIDER = { "id" => "rea-analysis-view", "name" => "REA analysis view projection", "version" => "1" }.freeze
    WINDOW_VIEWS = { "inspect_file_strings" => "file-strings", "inspect_byte_entropy" => "byte-entropy" }.freeze

    def inventory(record)
      result = record["normalized_result"]
      return unless result.is_a?(Hash)
      return result if result.key?("occurrences") && result.key?("nodes")
      step = Array(result["substeps"]).find { |v| v.is_a?(Hash) && v["operation"] == "inventory_artifact" }
      step&.dig("evidence", "normalized_result")
    end

    def collections(record)
      result = record["normalized_result"]
      return { "items" => result } if result.is_a?(Array)
      return {} unless result.is_a?(Hash)
      values = result.merge(inventory(record) || {})
      values["blocks"] = result["entropy"]["blocks"] if result["entropy"].is_a?(Hash)
      values.select { |key, rows| rows.is_a?(Array) && !%w[substeps limitations].include?(key) }
    end

    def project(record, view)
      expected = WINDOW_VIEWS[record["operation"]]
      return window_view(record, view) if expected && ["summary", expected].include?(view["kind"])
      groups = collections(record)
      data = record["normalized_result"]
      result = { "parent_evidence_id" => record["evidence_id"], "view" => view }
      case view["kind"]
      when "summary"
        result["operation"] = record["operation"]
        result["counts"] = groups.transform_values(&:size)
        result["manifest"] = inventory(record)["manifest"] if inventory(record)
        if record["operation"] == "read_bytes"
          result["summary"] = read_summary(data)
          total = data["returned_bytes"]
          result["coverage"] = { "status" => "complete-within-view", "examined" => total, "total" => total,
            "next_offset" => nil, "exhausted" => true }
        end
      when "page", "inventory", "native-inventory"
        collection = { "inventory" => "occurrences", "native-inventory" => "items" }.fetch(view["kind"], view["collection"])
        rows = groups.fetch(collection) { raise Error, "Choose a collection from #{groups.keys.join(", ")}." }
        result["rows"], result["coverage"] = page(rows, view)
      else
        raise Error, "Choose a summary, page, inventory, native-inventory, byte-entropy or file-strings view supported by this record."
      end
      Evidence.create(record["subject"], "inspect_analysis_view", result, links: [record["evidence_id"]],
        predicate_type: "rea.analysis-view", authority: record["authority"], limitations: record["limitations"])
    end

    def page(rows, view)
      offset = view.fetch("offset", 0)
      limit = view.fetch("limit", view["kind"] == "native-inventory" ? 64 : 32)
      unless offset.is_a?(Integer) && offset.between?(0, rows.size) && limit.is_a?(Integer) && limit.between?(1, 1000)
        raise Error, "Choose an offset inside the collection and a limit from 1 to 1000."
      end
      items = rows.slice(offset, limit)
      following = offset + items.size
      coverage = { "total" => rows.size, "examined" => items.size,
        "next_offset" => following < rows.size ? following : nil, "exhausted" => following == rows.size }
      [items, coverage]
    end

    def window_view(record, view)
      data = record["normalized_result"]
      entropy = record["operation"] == "inspect_byte_entropy"
      fields = entropy ? %w[blocks runs] : %w[strings]
      unless data.is_a?(Hash) && data["artifact"].is_a?(Hash) && fields.all? { |key| data[key].is_a?(Array) } &&
          data["limitations"].is_a?(Array) && data["limitations"].all?(String)
        raise Error, "Malformed windowed file Evidence."
      end
      summary = view["kind"] == "summary"
      allowed = summary ? %w[kind] : %w[kind offset limit]
      if entropy && !summary
        allowed << "collection"
        raise Error, "Choose blocks or runs." unless fields.include?(view["collection"])
      end
      raise Error, "Unexpected file view field." unless (view.keys - allowed).empty?
      view = { "offset" => 0, "limit" => 256 }.merge(view) unless summary
      parent = record["evidence_id"]
      parameters = { "parent_evidence_id" => parent, "view" => view }
      limits = (record["limitations"] | data["limitations"]).sort
      result = parameters.merge("kind" => view["kind"], "parent_operation" => record["operation"],
        "parent_digest" => parent.delete_prefix("ev_"), "artifact" => data["artifact"].slice("path", "sha256"),
        "limitations" => limits, "unknowns" => [])
      context = if entropy
        data.slice("artifact", "window", "block_size", "file_entropy", "thresholds").merge(
          "block_count" => data["blocks"].size, "run_count" => data["runs"].size)
      else
        data.slice("artifact", "window", "min_length", "encodings", "encoding_counts").merge("string_count" => data["strings"].size)
      end
      if summary
        total = data[fields.first].size
        context[fields.last] = data[fields.last].first(64)
        if entropy
          context["top_runs"] = data["runs"].min_by(10) do |run|
            unless run.is_a?(Hash) && run["length"].is_a?(Integer) && run["offset"].is_a?(Integer)
              raise Error, "Malformed entropy run."
            end
            [-run["length"], run["offset"]]
          end
        end
        result["summary"] = context
        result["coverage"] = { "status" => "complete-within-view", "examined" => total, "total" => total,
          "next_offset" => nil, "exhausted" => true }
      else
        result[entropy ? "entropy" : "file_strings"] = context
        window_page(result, data[view.fetch("collection", "strings")], view["offset"], view["limit"])
      end
      result["view_digest"] = Evidence.digest(result)
      Evidence.create(record["subject"], "inspect_analysis_view", result, links: [parent], parameters: parameters,
        predicate_type: "rea.analysis-view", provider: VIEW_PROVIDER, authority: record["authority"],
        locations: record["locations"], limitations: limits)
    end

    def window_page(result, rows, offset, limit)
      ceiling = 2**53 - 1
      unless offset.is_a?(Integer) && offset.between?(0, ceiling) && limit.is_a?(Integer) && limit.between?(1, ceiling)
        raise Error, "Choose a nonnegative offset and a positive limit."
      end
      # Reserve space for the widest possible coverage fields and SHA-256
      # before adding rows to REA's 1 MiB analysis view.
      widest = { "status" => "page", "total" => ceiling, "examined" => ceiling, "next_offset" => ceiling, "exhausted" => false }
      bytes = JSON.generate(result.merge("view_digest" => "0" * 64, "coverage" => widest, "items" => [])).bytesize
      items = []
      offset.upto([offset + limit, rows.size].min - 1) do |index|
        bytes += JSON.generate(rows[index]).bytesize + (items.empty? ? 0 : 1)
        break if bytes > 1 << 20 && items.any?
        items << rows[index]
      end
      following = offset + items.size
      result["items"] = items
      result["coverage"] = { "status" => items.empty? ? "empty" : "page", "total" => rows.size, "examined" => items.size,
        "next_offset" => following < rows.size ? following : nil, "exhausted" => following >= rows.size }
    end

    def read_summary(data)
      hex = data["bytes_hex"] if data.is_a?(Hash)
      unless hex.is_a?(String) && hex.bytesize.even? && hex.bytesize / 2 == data["returned_bytes"] && /\A[0-9a-f]*\z/i.match?(hex)
        raise Error, "Malformed byte read Evidence."
      end
      preview = hex.byteslice(0, 256)
      data.slice("address", "requested_bytes", "returned_bytes", "complete").merge(
        "bytes_sha256" => Digest::SHA256.hexdigest([hex].pack("H*")), "preview_bytes" => preview.size / 2, "preview_hex" => preview)
    end

    def compare(left, right)
      before, after = [left, right].map { |r| index(r) }
      rows = (before.keys | after.keys).sort.filter_map do |path|
        a, b = before[path], after[path]
        next if a && b && a == b && a["sha256"]
        status = if !a then "added"
                 elsif !b then "removed"
                 elsif !a["sha256"] || !b["sha256"] then "unknown"
                 else "changed"
                 end
        { "logical_path" => path, "status" => status, "before" => a, "after" => b }
      end
      ids = [left, right].map { |r| r["evidence_id"] }
      result = { "left" => ids.first, "right" => ids.last, "rows" => rows,
                 "counts" => rows.map { |row| row["status"] }.tally, "unchanged" => (before.keys | after.keys).size - rows.size }
      Evidence.create(right["subject"], "compare_artifacts", result, links: ids, limitations: (left["limitations"] | right["limitations"]))
    end

    def compare_modules(left, right)
      before, after = [left, right].map do |record|
        modules = collections(record).fetch("modules") { raise Error, "Expected JavaScript modules." }
        modules.to_h { |row| [row.fetch("path"), row] }
      end
      changes = (before.keys | after.keys).sort.filter_map do |path|
        a, b = before[path], after[path]
        delta = {}
        %w[imports exports].each do |key|
          old = a ? a.fetch(key) : []
          new = b ? b.fetch(key) : []
          delta[key] = { "added" => new - old, "removed" => old - new } unless old.sort == new.sort
        end
        next if a && b && delta.empty?
        status = a && b ? "changed" : a ? "removed" : "added"
        { "path" => path, "status" => status }.merge(delta)
      end
      result = { "items" => changes, "summary" => changes.map { |row| row["status"] }.tally }
      Evidence.create(right["subject"], "compare_application_versions", result,
        links: [left["evidence_id"], right["evidence_id"]], limitations: left["limitations"] | right["limitations"])
    end

    def index(record)
      graph = inventory(record)
      raise Error, "Expected an artifact inventory." unless graph && graph.dig("coverage", "status") == "complete"
      nodes = graph["nodes"].to_h { |n| [n["artifact_id"], n["sha256"]] }
      result = {}
      graph["occurrences"].each do |entry|
        next if entry["entry_kind"] == "directory" || (entry["logical_path"] == "." && graph.dig("coverage", "scope") == "container-entries")
        path = entry["logical_path"]
        raise Error, "Ambiguous duplicate path #{path}." if result.key?(path)
        sha = entry["hash_status"] == "verified" ? nodes[entry["artifact_id"]] : nil
        result[path] = entry.slice("declared_size", "artifact_format", "executable").merge("sha256" => sha)
      end
      result
    end

    def trace(record, seed, direction)
      raise Error, "Specify forward, backward or both." unless %w[forward backward both].include?(direction)
      groups = collections(record)
      modules = groups.fetch("modules") { raise Error, "Expected a JavaScript analysis." }
      edges = groups.fetch("imports", []).select { |edge| edge["to"] }
      graph = Hash.new { |h, key| h[key] = [] }
      edges.each do |edge|
        from, to = edge.values_at("from", "to")
        graph[from] << to unless direction == "backward"
        graph[to] << from unless direction == "forward"
      end
      value = seed["value"]
      raise Error, "Choose a module path as the seed." unless seed["kind"] == "module" && modules.any? { |m| m["path"] == value }
      distances, queue = { value => 0 }, [value]
      queue.each do |name|
        graph[name].each do |next_name|
          next if distances.key?(next_name)
          distances[next_name] = distances[name] + 1
          queue << next_name
        end
      end
      result = { "source_evidence_id" => record["evidence_id"], "modules" => distances.map { |path, n| { "path" => path, "distance" => n } },
                 "calls" => groups.fetch("calls", []).select { |c| distances.key?(c["path"]) } }
      Evidence.create(record["subject"], "trace_application_feature", result, links: [record["evidence_id"]],
        parameters: { "seed" => seed, "direction" => direction }, limitations: record["limitations"])
    end
  end
end
