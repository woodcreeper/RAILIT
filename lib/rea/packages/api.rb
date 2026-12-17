module Rea
  module Packages
    class Api < Reader
      NAME = "REA offline API contract inventory"
      FILE_BYTES = [32 << 20, 32 << 20].freeze
      METHODS = %w[get put post delete options head patch trace].freeze
      METADATA = %w[$ref summary description servers parameters].freeze
      TOKEN = /\A[!#$%&'*+.^_\x60|~0-9A-Za-z-]+\z/
      LIMITATIONS = [
        "Operations are document declarations, not evidence of runtime implementation, reachability or authorization.",
        "Operations are inventoried under paths, including reachable same-document Path Items. Callbacks, webhooks, standalone components, servers, parameters, schemas, request/response contracts and security are outside this inventory.",
        "Path Item resolution follows same-document JSON Pointer fragments. External, invalid, cyclic, missing or conflicting targets leave adjacent inline operations unknown.",
        "Transport userinfo credentials are excluded from reference URIs. credential_redacted marks the exclusion; an ambiguous credential span leaves the displayed reference unknown. Other reference text is preserved.",
        "This is a structural inventory, not full OpenAPI schema validation. operationId values are preserved without assuming uniqueness; operation_key matches exact method/path spelling, not semantic equivalence across APIs."
      ].freeze

      def parse(bytes)
        @predicate = "rea.api-contract-inventory"
        @sha = @artifact["sha256"]
        @remaining = 32 << 20
        @args["max_file_bytes"] ||= FILE_BYTES.first
        @args["format"] ||= "openapi-json"
        raise Error, "operations_path requires GraphQL." if @args.key?("operations_path")
        @root = document(bytes.force_encoding("UTF-8"))
        version = @root["openapi"] if @root.is_a?(Hash)
        unless string(version)&.match?(/\A3\.[012]\.(?:0|[1-9]\d*)\z/)
          raise Error, "Expected an OpenAPI 3.0, 3.1 or 3.2 document."
        end
        @methods = version.start_with?("3.2.") ? METHODS + ["query"] : METHODS
        @operations, @references, @diagnostics = [], [], {}
        metadata = @root["info"].is_a?(Hash) ? @root["info"] : {}
        info = %w[title version].to_h { |key| [key, string(metadata[key])] }
        reserve(4096, @path, version, *info.values)
        if info.value?(nil)
          diagnostic("invalid-info", "/info", "Info title/version are not both present strings; usable metadata and operation slots are retained without claiming a valid OpenAPI document.")
        end
        paths = @root["paths"]
        state = @root.key?("paths") ? "malformed" : "absent"
        state = "object" if paths.is_a?(Hash)
        if state == "malformed" || (state == "absent" && version.start_with?("3.0."))
          diagnostic("invalid-paths", "/paths", "paths must be an object and is required for OpenAPI 3.0; a missing or malformed inventory is not proof of zero operations.")
        end
        examined = 0
        if state == "object"
          paths.each do |path, item|
            next if path.start_with?("x-")
            reserve(512 + path.length * 16)
            inspect_item(path, item, "/paths/#{escape(path)}")
            examined += 1
          end
        end
        declared = @operations.count { |op| op["state"] == "declared" }
        unresolved = @references.count { |ref| ref["state"] != "resolved" }
        { "contract_id" => "api_contract_#{@sha}", "format" => @args["format"], "openapi" => version, "info" => info,
          "operations" => @operations, "path_item_references" => @references, "diagnostics" => @diagnostics.values,
          "summary" => { "operation_slots" => @operations.size, "declared" => declared, "unknown" => @operations.size - declared,
            "unresolved_path_items" => unresolved, "diagnostics" => @diagnostics.size },
          "source_coverage" => { "scope" => "path-operations", "paths_state" => state, "path_entries_examined" => examined,
            "status" => unresolved.zero? && @diagnostics.empty? ? "complete-within-scope" : "partial",
            "reference_resolution" => "same-document-path-items", "schema_validation" => "not-performed",
            "duplicate_json_members" => @args["format"] == "openapi-yaml" ? "rejected" : "last-value-wins" } }
      end

      private

      def document(bytes)
        raise Error, "Invalid UTF-8 in API contract." unless bytes.valid_encoding?
        case @args["format"]
        when "openapi-json"
          raise Error, "max_alias_expansions requires YAML." if @args.key?("max_alias_expansions")
          @limitations << "Source JSON members use last-value-wins parsing. Original bytes remain in the caller-selected artifact, identified by SHA-256; this Evidence does not embed the complete source document."
          JSON.parse(bytes.delete_prefix("\uFEFF"), allow_duplicate_key: true)
        when "openapi-yaml"
          @limitations << "YAML is composed into the same JSON-compatible shape before this inventory; comments, anchors after alias expansion, tags and document styles are not retained. A repeated mapping key is rejected rather than resolved last-value-wins. Original bytes remain in the caller-selected artifact, identified by SHA-256; this Evidence does not embed the complete source document."
          yaml_document(bytes)
        else
          raise Error, "Native API inspection supports OpenAPI JSON and YAML. GraphQL requires the compatibility engine."
        end
      rescue JSON::ParserError
        raise Error, "Invalid OpenAPI JSON."
      end

      def yaml_document(bytes)
        require "psych"
        @aliases = @args["max_alias_expansions"] = limit("max_alias_expansions", 100, 1_000_000)
        @anchors = {}
        documents = Psych.parse_stream(bytes).children
        raise Error, "Expected one OpenAPI YAML document." unless documents.one?
        yaml_value(documents.first.root, 0)
      rescue Psych::SyntaxError
        raise Error, "Invalid OpenAPI YAML."
      end

      # Walk only YAML data nodes. Resolve aliases to completed values, never Ruby objects or cycles.
      def yaml_value(node, depth)
        raise Error, "Invalid or excessively nested OpenAPI YAML." if !node || depth > 100 || node.tag
        case node
        when Psych::Nodes::Alias
          raise Error, "Exceeded max_alias_expansions." if (@aliases -= 1).negative?
          return @anchors.fetch(node.anchor) { raise Error, "Invalid or recursive YAML alias." }
        when Psych::Nodes::Scalar
          value = node.value
          if node.plain && value.match?(/\A(?:|null|Null|NULL|~|true|false|True|False|TRUE|FALSE|[+-]?(?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d+)?)\z/)
            value = nil # The inventory only reads string scalars.
          end
        when Psych::Nodes::Sequence
          value = node.children.map { |child| yaml_value(child, depth + 1) }
        when Psych::Nodes::Mapping
          value = {}
          node.children.each_slice(2) do |key, child|
            raise Error, "Expected scalar YAML keys." unless key.scalar? && !key.tag
            raise Error, "Repeated YAML key." if value.key?(key.value)
            value[key.value] = yaml_value(child, depth + 1)
          end
        end
        @anchors[node.anchor] = value if node.anchor
        value
      end

      def reserve(bytes, *strings)
        @remaining -= bytes + 12 * strings.compact.sum(&:length)
        raise Error, "API contract inventory exceeds its memory allowance." if @remaining.negative?
      end

      def diagnostic(code, pointer, message)
        return if @diagnostics.key?([code, pointer])
        reserve(1024, pointer)
        @diagnostics[[code, pointer]] = { "diagnostic_id" => "api_contract_diagnostic_#{Evidence.digest([@sha, pointer, code])}",
          "source_pointer" => pointer, "code" => code, "message" => message }
      end

      def inspect_item(path, item, pointer)
        unless path.start_with?("/")
          return diagnostic("invalid-path-key", pointer, "A Paths entry must start with /; it was not interpreted as an endpoint.")
        end
        unless item.is_a?(Hash)
          return diagnostic("invalid-path-item", pointer, "Path Item must be an object; its operations are unknown.")
        end
        sources = [[item, pointer]]
        unresolved = item.key?("$ref") && reference(path, "#{pointer}/$ref", item["$ref"], sources)
        seen = {}
        sources.each do |fields, origin|
          if fields.key?("$ref") && !string(fields["$ref"])
            diagnostic("invalid-path-reference", "#{origin}/$ref", "Path Item $ref must be a string; reference resolution was not attempted.")
          end
          each_slot(fields, origin) do |method, source, value|
            valid = value.is_a?(Hash)
            id = string(value["operationId"]) if valid
            unless seen[method]
              seen[method] = true
              reserve(1536 + 32 * path.length + 24 * method.length, id, origin == pointer ? nil : source)
              key = [@sha, source]
              key << path unless origin == pointer
              reason = "unresolved-path-item-reference" if unresolved
              reason = "malformed-operation" unless valid
              @operations << { "operation_id" => "api_operation_#{Evidence.digest(key)}",
                "operation_key" => "api_operation_key_#{Evidence.digest([path, method])}", "method" => method, "path" => path,
                "declared_id" => id, "source_pointer" => source, "state" => reason ? "unknown" : "declared", "reason" => reason }
            end
            if !valid
              diagnostic("invalid-operation", source, "The method's value is not an Operation Object.")
            elsif value.key?("operationId") && !id
              diagnostic("invalid-operation-id", "#{source}/operationId", "operationId is present but is not a string; its identity remains unavailable.")
            end
          end
        end
      end

      def each_slot(fields, pointer)
        fields.each do |key, value|
          next if METADATA.include?(key) || key.start_with?("x-")
          source = "#{pointer}/#{escape(key)}"
          if @methods.include?(key)
            yield key.upcase, source, value
          elsif key == "additionalOperations" && @methods.include?("query")
            unless value.is_a?(Hash)
              diagnostic("invalid-additional-operations", source, "additionalOperations must be an object mapping HTTP method tokens to Operation Objects.")
              next
            end
            value.each do |method, entry|
              reserve(512 + method.length * 24)
              slot = "#{source}/#{escape(method)}"
              if !TOKEN.match?(method) || @methods.any? { |name| method == name.upcase }
                diagnostic("invalid-additional-method", slot, "The additional HTTP method is not a token or duplicates a fixed method; it is not treated as a valid operation.")
              else
                yield method, slot, entry
              end
            end
          else
            reserve(512 + key.length * 24)
            diagnostic("unknown-path-item-field", source, "This field is not an operation or a recognized Path Item field in the selected OpenAPI minor version.")
          end
        end
      end

      def reference(path, pointer, ref, sources)
        value = string(ref)
        reason = resolve(sources) if value
        target = sources[1]&.last unless reason
        reserve(1024, path, pointer, value, target)
        safe = url(value)
        row = { "reference_id" => "api_path_reference_#{Evidence.digest([@sha, pointer])}",
          "path" => path, "source_pointer" => pointer, "reference" => safe["url"],
          "credential_redacted" => safe["url_credentials_redacted"], "state" => value ? "unresolved" : "malformed" }
        row["reason"] = reason if reason
        row.merge!("target_pointer" => target, "state" => "resolved") if target
        @references << row
        target.nil?
      end

      def resolve(sources)
        require "uri"
        seen, keys = {}, {}
        loop do
          item = sources.last.first
          seen[item.object_id] = true
          item.each_key do |key|
            next if key == "$ref"
            reserve(32 + key.length * 2)
            return "conflicting-fields" if keys[key]
            keys[key] = true
          end
          return unless item.key?("$ref")
          ref = string(item["$ref"])
          return "invalid-target" unless ref
          return "external-reference" unless ref.start_with?("#")
          reserve(256 + ref.length * 24)
          pointer = URI::DEFAULT_PARSER.unescape(ref.delete_prefix("#"))
          unless pointer.valid_encoding? && pointer.start_with?("/") && !ref.match?(/%(?!\h\h)/) && !pointer.match?(/~(?![01])/)
            return "invalid-fragment"
          end
          value = @root
          pointer.split("/", -1).drop(1).each do |token|
            token = token.gsub("~1", "/").gsub("~0", "~")
            if value.is_a?(Array) && token.match?(/\A(?:0|[1-9]\d{0,8})\z/)
              value = value.fetch(token.to_i) { return "missing-target" }
            elsif value.is_a?(Hash)
              value = value.fetch(token) { return "missing-target" }
            else
              return "missing-target"
            end
          end
          return "invalid-target" unless value.is_a?(Hash)
          return "cyclic-reference" if seen[value.object_id]
          sources << [value, pointer]
        end
      end
    end
  end
end
