module Rea
  # Keep the small, explicit subset of an export's return values that syntax proves.
  class ExportShapes
    def self.collect(program, path)
      rows = []
      budget = 4096
      program.fetch("body", []).each do |statement|
        default = statement["type"] == "ExportDefaultDeclaration"
        next unless default || statement["type"] == "ExportNamedDeclaration"
        node = statement["declaration"]
        next unless node
        declarations = node["type"] == "VariableDeclaration" ? node["declarations"] : [node]
        declarations.each do |decl|
          name = default ? "default" : decl.dig("id", "name")
          fn = decl["init"] || decl
          next unless name && %w[FunctionDeclaration FunctionExpression ArrowFunctionExpression].include?(fn["type"])
          body = fn["body"]
          next unless body
          if body["type"] == "BlockStatement"
            statements = body["body"]
            next unless statements.one? && statements.first["type"] == "ReturnStatement"
            body = statements.first["argument"]
          end
          body = unwrap(body)
          next unless body && body["type"] == "ObjectExpression"
          shape = { "value_status" => "object", "fields" => [], "property_coverage" => [] }
          budget = project(body, "", shape, budget, 0)
          rows << { "module_path" => path, "exported_name" => name, "static_return_shapes" => [shape] }
        end
      end
      rows
    end

    def self.unwrap(node)
      node = node["expression"] while node && %w[ParenthesizedExpression TSAsExpression TSSatisfiesExpression].include?(node["type"])
      node
    end

    def self.project(node, prefix, shape, budget, depth)
      raise Error, "Return shape exceeds projection limits." if budget <= 0 || depth > 16
      budget -= 1
      seen = {}
      coverage = { "path" => prefix, "status" => "complete", "omitted" => 0 }
      shape["property_coverage"] << coverage
      node["properties"].each do |property|
        key = property["key"]
        name = key && !property["computed"] && (key["name"] || key["value"])
        unless name.is_a?(String) && name.bytesize <= 512 && name != "__proto__" && !seen[name]
          coverage["status"] = "partial"
          coverage["omitted"] += 1
          next
        end
        seen[name] = true
        path = "#{prefix}/#{name.gsub("~", "~0").gsub("/", "~1")}"
        value = unwrap(property["value"])
        if value["type"] == "ObjectExpression"
          budget = project(value, path, shape, budget, depth + 1)
        else
          raise Error, "Too many return fields." if (budget -= 1).negative?
          literal = value["type"] == "Literal" && !value["regex"] && !value["bigint"] && value.key?("value")
          v = value["value"]
          literal = false if (v.is_a?(Numeric) && (!v.finite? || v.abs >= 2**53)) || (v.is_a?(String) && v.bytesize > 4096)
          shape["fields"] << { "path" => path, "presence" => "present", "state" => literal ? "literal" : "unknown",
            "value" => literal ? v : nil, "reason" => literal ? nil : "dynamic-value" }
        end
      end
      budget
    end

    def self.compare(left, right, args)
      ids = [left, right].map { |record| record.fetch("evidence_id") }
      raise Error, "Choose distinct JavaScript records." if ids.first == ids.last
      a, b = [left, right].zip(%w[left right]).map do |record, side|
        new(record, args.fetch("#{side}_module_path"), args.fetch("#{side}_export_name"))
      end
      changes = (a.fields.keys | b.fields.keys).sort.filter_map do |path|
        x, y = a.fields[path], b.fields[path]
        status = if a.uncertain?(path) || b.uncertain?(path) then "unknown"
        elsif !x then "added"
        elsif !y then "removed"
        elsif x["value"] != y["value"] then "changed"
        end
        next unless status
        row = { "path" => path, "status" => status, "left" => x, "right" => y, "evidence_links" => ids }
        row.merge("change_id" => "jesc_change_#{Evidence.digest(row)}")
      end
      totals = %w[added removed changed unknown].to_h { |status| [status, 0] }
      changes.each { |row| totals[row["status"]] += 1 }
      limits = ["One direct object return per export. Computed keys, spreads and nonliteral values can leave comparisons unresolved."]
      partial = totals["unknown"].positive? || a.partial? || b.partial?
      result = { "left" => a.selector, "right" => b.selector, "changes" => changes, "summary" => totals,
        "evidence_links" => ids, "limitations" => limits, "coverage" => { "status" => partial ? "partial" : "complete-within-inputs" } }
      result["comparison_id"] = "jesc_#{Evidence.digest(result)}"
      Evidence.create(right["subject"], "compare_javascript_export_shapes", result, parameters: args, links: ids, limitations: limits)
    end

    attr_reader :fields, :selector

    def initialize(record, path, name)
      raise Error, "Expected a JavaScript analysis." unless record["operation"] == "analyze_javascript_application"
      result = record.fetch("normalized_result")
      observations = result["export_shapes"] || result.dig("graph", "nodes")&.flat_map do |node|
        node.fetch("observations").map { |obs| obs.fetch("properties") }
      end
      candidates = Array(observations).select do |row|
        row["module_path"] == path && row["exported_name"] == name && row["static_return_shapes"]
      end
      raise Error, "Select one export with an explicit object return." unless candidates.one?
      shapes = candidates.first.fetch("static_return_shapes")
      unless shapes.one? && shapes.first["value_status"] == "object" && !candidates.first.dig("return_shape_coverage", "omitted_return_sites").to_i.positive?
        raise Error, "Expected one object return with no omitted variants."
      end
      shape = shapes.first
      @selector = { "evidence_id" => record["evidence_id"], "module_path" => path, "exported_name" => name, "status" => "selected" }
      @partial = shape.fetch("property_coverage").filter_map { |c| c.fetch("path") if c["status"] != "complete" }.to_set
      @fields = shape.fetch("fields").to_h { |field| [field.fetch("path"), field] }
      raise Error, "Too many or duplicate return fields." if @fields.size > 4096 || @fields.size != shape["fields"].size
    end

    def partial? = @partial.any?

    def uncertain?(path)
      return true if fields.key?(path) && fields[path]["state"] != "literal"
      return false unless partial?
      raise Error, "Invalid field path." unless path.is_a?(String) && path.bytesize <= 32_768
      until path.empty?
        path = path.rpartition("/").first
        return true if @partial.include?(path)
      end
      false
    end
  end
end
