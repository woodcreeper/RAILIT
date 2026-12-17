module Rea
  module Views
    extend self

    def inventory(record)
      result = record["normalized_result"]
      return unless result.is_a?(Hash)
      return result if result.key?("occurrences") && result.key?("nodes")
      step = Array(result["substeps"]).find { |v| v.is_a?(Hash) && v["operation"] == "inventory_artifact" }
      step&.dig("evidence", "normalized_result")
    end

    def collections(record)
      result = record["normalized_result"]
      return {} unless result.is_a?(Hash)
      values = result.merge(inventory(record) || {})
      values["blocks"] = result["entropy"]["blocks"] if result["entropy"].is_a?(Hash)
      values.select { |key, rows| rows.is_a?(Array) && !%w[substeps limitations].include?(key) }
    end

    def project(record, view)
      groups = collections(record)
      result = { "parent_evidence_id" => record["evidence_id"], "view" => view }
      case view["kind"]
      when "summary"
        result["operation"] = record["operation"]
        result["counts"] = groups.transform_values(&:size)
        result["manifest"] = inventory(record)["manifest"] if inventory(record)
      when "page", "inventory"
        collection = view["kind"] == "inventory" ? "occurrences" : view["collection"]
        rows = groups.fetch(collection) { raise Error, "Choose a collection from #{groups.keys.join(", ")}." }
        offset, limit = view.fetch("offset", 0), view.fetch("limit", 32)
        unless offset.is_a?(Integer) && offset.between?(0, rows.size) && limit.is_a?(Integer) && limit.between?(1, 1000)
          raise Error, "Choose an offset inside the collection and a limit from 1 to 1000."
        end
        result["rows"] = rows.slice(offset, limit)
        following = offset + result["rows"].length
        result["coverage"] = { "total" => rows.size, "examined" => result["rows"].length,
                               "next_offset" => following < rows.size ? following : nil, "exhausted" => following == rows.size }
      else
        raise Error, "Expected a summary or page view."
      end
      Evidence.create(record["subject"], "inspect_analysis_view", result, links: [record["evidence_id"]],
        predicate_type: "rea.analysis-view", limitations: record["limitations"])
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
