module Rea
  module Apple
    class KeyedArchive
      # A binary UID is an index, never an instruction to resolve or allocate a class.
      class Reader < Plist
        private

        def object(index, depth)
          start = @offsets[index]
          marker = @bytes.getbyte(start) if start
          return super unless marker&.between?(0x80, 0x8f)
          admit(depth)
          width = marker - 0x7f
          raise Error, "Invalid archive UID." if start + width >= @ends.fetch(start) || width > 8
          { "CF$UID" => uint(@bytes.byteslice(start + 1, width)) }
        end
      end

      LIMITATIONS = [
        "Archive classes are never instantiated. Class names and serialized fields are observed; class-specific semantics are unknown.",
        "Conditional references serialized as UID 0 cannot be distinguished from ordinary nil references. Missing fields remain absent in the raw serialized value.",
        "Root selection selects the named $top entry; object pagination retains original indices and does not recursively expand references."
      ].freeze

      attr_reader :sha, :objects, :roots

      def initialize(bytes)
        @sha = Digest::SHA256.hexdigest(bytes)
        @plist = Reader.new(bytes).parse
        data = @plist["value"]
        unless data.is_a?(Hash) && data["$archiver"].is_a?(String) && data["$objects"].is_a?(Array) &&
            data["$top"].is_a?(Hash) && data["$top"].any?
          raise Error, "Expected a keyed plist with an object table and named roots."
        end
        @archiver, @objects, @roots = data.values_at("$archiver", "$objects", "$top")
      end

      def project(name, args)
        offset = Apple.limit(args, "offset", 0, 2**53 - 1, 0)
        limit = Apple.limit(args, "limit", 256, 20_000)
        roots = args.key?("root") ? @roots.slice(args["root"]) : @roots
        raise Error, "Choose a named archive root." if roots.empty?
        page = []
        @references = []
        @total = 0
        roots.keys.sort.each { |key| scan(roots[key], nil, [key], true) }
        @objects.each_with_index do |value, index|
          selected = index >= offset && index < offset + limit
          scan(value, index, [], selected)
          page << describe(index) if selected
        end
        { "archive_path" => name, "archive_sha256" => @sha, "archive_format" => "#{@plist['format']}-plist",
          "archiver" => @archiver, "roots" => roots, "objects" => page, "references" => @references,
          "total_objects" => @objects.size, "total_references" => @total, "offset" => offset,
          "next_offset" => offset + limit < @objects.size ? offset + limit : nil, "truncated" => page.size != @objects.size,
          "limitations" => LIMITATIONS + @plist["limitations"] }
      end

      def uid(value)
        n = value["CF$UID"] if value.is_a?(Hash) && value.size == 1
        n if n.is_a?(Integer) && n.between?(0, 2**53 - 1)
      end

      def class_name(id)
        object = @objects[id] if id
        descriptor = uid(object["$class"]) if object.is_a?(Hash)
        row = @objects[descriptor] if descriptor
        row["$classname"] if row.is_a?(Hash) && row["$classname"].is_a?(String)
      end

      private

      def describe(id)
        value = @objects[id]
        fields = value.is_a?(Hash) ? value : {}
        name = class_name(id)
        kind = if id.zero? && value == "$null" then "nil"
        elsif value.is_a?(Array) then "array"
        elsif !value.is_a?(Hash) || fields.key?("$plist_type") then "scalar"
        elsif fields["$classname"].is_a?(String) then "class-descriptor"
        elsif fields.key?("$class") then "archived-object"
        else "dictionary"
        end
        status = if kind == "nil" then "nil"
        elsif fields.key?("$class") then name ? "unknown-class" : "unresolved-class"
        else "observed"
        end
        { "id" => id, "kind" => kind, "class_id" => uid(fields["$class"]), "class_name" => name, "status" => status, "value" => value }
      end

      def scan(value, source, path, selected)
        if value.is_a?(Hash) && value.size == 1 && value["CF$UID"].is_a?(Numeric)
          @total += 1
          return unless selected
          target = uid(value)
          status = if !target then "malformed"
          elsif target >= @objects.size then "unresolved"
          elsif target.zero? && @objects.first == "$null" then "nil"
          else "resolved"
          end
          @references << { "source" => source, "path" => path, "target" => target, "status" => status, "raw" => value }
        elsif value.is_a?(Hash)
          value.keys.sort.each { |key| scan(value[key], source, path + [key], selected) }
        elsif value.is_a?(Array)
          value.each_with_index { |child, i| scan(child, source, path + [i], selected) }
        end
      end
    end
  end
end
