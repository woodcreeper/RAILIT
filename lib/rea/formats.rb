module Rea
  module Formats
    PATH = { type: "string", minLength: 1, description: "Absolute local path" }.freeze
    DETAIL = { type: "string", enum: %w[summary complete] }.freeze
    LIMITS = {
      "dependency_rows" => 65_536, "variants" => 4096, "rejected_versions" => 65_536,
      "exclusions" => 65_536, "unresolved_records" => 65_536, "xml_nodes" => 1 << 20,
      "repeated_variant_name_chars" => 4 << 20
    }.freeze

    def self.budget(default, maximum, minimum = 1)
      { type: "integer", minimum: minimum, maximum: maximum, default: default }
    end

    ZIP_OPTIONS = { path: PATH, max_entries: budget(4096, 65_536), detail: DETAIL }.freeze
    MANIFEST = budget(1 << 20, 16 << 20).freeze
    TOOLS = {
      "inspect_maven_gradle_metadata" => [
        "Read Maven POM or Gradle module coordinates, dependencies, constraints, variants and unresolved declarations.",
        { path: PATH, max_file_bytes: MANIFEST, report_limits: { type: "object", additionalProperties: false,
          properties: LIMITS.transform_values { |value| budget(value, 2**31 - 1) } } }, %w[path]
      ],
      "inspect_nuget_nupkg" => [
        "Inspect a NuGet package manifest, dependency groups and file inventory without restoring it.",
        ZIP_OPTIONS.merge(max_file_bytes: budget(256 << 20, 512 << 20, 16), max_nuspec_bytes: MANIFEST), %w[path]
      ],
      "inspect_python_wheel" => [
        "Read a wheel's tags, requirements, entry points and file inventory, checking member digests against RECORD.",
        ZIP_OPTIONS.merge(max_file_bytes: budget(256 << 20, 512 << 20, 16), max_metadata_bytes: budget(4 << 20, 16 << 20),
          max_verified_bytes: budget(512 << 20, 0xffffffff, 0)), %w[path]
      ],
      "inspect_vsix_package" => [
        "Inspect a VS Code extension's manifest, activation events, entry points and ZIP members without installing it.",
        ZIP_OPTIONS.merge(max_file_bytes: budget(64 << 20, 512 << 20, 16), max_manifest_bytes: MANIFEST, max_member_bytes: MANIFEST), %w[path]
      ]
    }.freeze

    def self.call(operation, path, args = {})
      reader = { "inspect_maven_gradle_metadata" => Metadata, "inspect_nuget_nupkg" => Nuget,
                 "inspect_python_wheel" => Wheel, "inspect_vsix_package" => Vsix }.fetch(operation)
      params = args.transform_keys(&:to_s)
      params["report_limits"] = Rea.json(params["report_limits"]) if params["report_limits"].is_a?(String)
      limits = TOOLS.fetch(operation)[1].except(:path, :detail).to_h do |name, schema|
        key = name.to_s
        [key, validate(key, schema, params.fetch(key) { schema.fetch(:default, {}) })]
      end
      absolute = Rea.path(path)
      bytes = Rea.read(absolute, limit: limits.fetch("max_file_bytes"))
      sha = Digest::SHA256.hexdigest(bytes)
      result = reader.new(limits, absolute).parse(bytes)
      result["artifact"] = { "path" => absolute, "sha256" => sha, "bytes" => bytes.bytesize }
      provider = { "id" => operation.sub("inspect_", "rea-").tr("_", "-"), "name" => reader::NAME, "version" => "1" }
      locations = [{ "kind" => "artifact-path", "path" => absolute }]
      locations << { "kind" => "file-offset-range", "start" => 0, "end" => bytes.bytesize } if reader == Metadata
      Evidence.create(Evidence.subject(absolute, sha, "file"), operation, result, provider: provider,
        parameters: params.merge("path" => absolute), locations: locations, limitations: result["limitations"],
        confidence: "observed", caller_input_path: path)
    end

    def self.validate(key, schema, value)
      if schema[:type] == "object"
        raise Error, "Invalid #{key}." unless value.is_a?(Hash) && (value.keys - schema[:properties].keys).empty?
        return schema[:properties].to_h { |k, spec| [k, validate(k, spec, value.fetch(k, spec[:default]))] }
      end
      unless value.is_a?(Integer) && value.between?(schema[:minimum], schema[:maximum])
        raise Error, "#{key} must be between #{schema[:minimum]} and #{schema[:maximum]}."
      end
      value
    end

    class Reader
      def initialize(limits, path)
        @limits, @path = limits, path
        @limitations = self.class::LIMITATIONS.dup
      end

      private

      def xml(bytes, label, required: false, malformed: "#{label} is not well-formed XML.",
              doctype: "#{label} declares a document type, which is unsupported.")
        require "nokogiri"
        # Count before constructing a DOM so the caller's tree budget bounds allocation.
        remaining = @limits.dig("report_limits", "xml_nodes") || LIMITS["xml_nodes"]
        Nokogiri::XML::Reader(bytes, nil, nil, Nokogiri::XML::ParseOptions::NONET).each do |node|
          next if node.node_type == Nokogiri::XML::Reader::TYPE_END_ELEMENT
          if node.node_type == Nokogiri::XML::Reader::TYPE_DOCUMENT_TYPE
            raise Error, doctype if required
            @limitations << doctype
            return
          end
          remaining -= node.attribute_count + 1
          raise Error, "Exceeded xml_nodes." if remaining.negative?
        end
        Nokogiri::XML::Document.parse(bytes) { |config| config.strict.nonet }.root
      rescue Nokogiri::XML::SyntaxError
        raise Error, malformed if required
        @limitations << malformed
        nil
      end

      def children(node, name)
        return [] unless node
        node.element_children.select { |e| e.name == name && e.namespace&.href == node.namespace&.href }
      end

      def clean(text)
        value = text&.strip
        value unless value.to_s.empty?
      end

      def direct_text(node)
        return unless node
        clean(node.children.filter_map { |item| item.text if item.text? || item.cdata? }.join)
      end

      def boolean(value)
        { "true" => true, "false" => false }[value&.downcase]
      end

      def url(value)
        # Keep the spelling of the path intact, including relative segments.
        filtered = value&.sub(%r{\A([[:space:]\uFEFF]*(?:[a-z][a-z0-9+.-]*://|[/\\]{2,}))[^/?#\\\r\n\t]*@}i, '\1')
        if filtered == value && value&.delete("\r\n\t")&.match?(%r{\A[[:space:]\uFEFF]*(?:(?:https?|wss?|ftp):|[/\\]{2,})[/\\]*[^/?#\\]*@}i)
          filtered = nil
        end
        { "url" => filtered, "url_credentials_redacted" => value != filtered }
      end
    end

    class Package < Reader
      private

      def inventory(bytes, &classify)
        require "zip"
        raise Error, "Expected a ZIP archive." unless bytes.start_with?("PK\x03\x04", "PK\x05\x06")
        count = Zip::CentralDirectory.new.count_entries(StringIO.new(bytes))
        raise Error, "ZIP exceeds max_entries." if count > @limits["max_entries"]
        zip = Zip::File.open_buffer(bytes)
        raise Error, "Missing or duplicate ZIP entries." unless count == zip.size
        @entries = {}
        zip.each do |entry|
          next if entry.directory?
          name = entry.name.dup.force_encoding("UTF-8")
          raise Error, "Invalid ZIP member name." unless name.valid_encoding? && !name.include?("\0")
          path = name.tr("\\", "/").sub(%r{\A(?:\./)+}, "")
          next if path.empty?
          raise Error, "Duplicate ZIP member." if @entries.key?(path)
          @entries[path] = entry
        end
        @entries.map do |path, entry|
          { "name" => entry.name.dup.force_encoding("UTF-8"), "path" => path, "uncompressed_size" => entry.size,
            "compressed_size" => entry.compressed_size, "encrypted" => entry.encrypted? }.merge(classify.call(path))
        end
      rescue Zip::Error, Zlib::Error, EOFError, ArgumentError, RangeError
        raise Error, "Invalid ZIP directory."
      end

      def read_member(path, limit)
        data = +"".b
        each_chunk(path, limit) { |chunk| data << chunk }
        data
      end

      def each_chunk(path, limit)
        entry = @entries.fetch(path)
        raise Error, "ZIP member exceeds #{limit}." if entry.size > @limits.fetch(limit)
        raise Error, "Cannot read a linked ZIP member." if entry.symlink?
        size = crc = 0
        entry.get_input_stream do |io|
          while (chunk = io.read(64 << 10)) && !chunk.empty?
            size += chunk.bytesize
            raise Error, "ZIP member exceeds declared size." if size > entry.size
            crc = Zlib.crc32(chunk, crc)
            yield chunk
          end
        end
        raise Error, "ZIP member failed integrity check." unless size == entry.size && crc == entry.crc
      rescue Zip::Error, Zlib::Error, EOFError, ArgumentError, RangeError
        raise Error, "Invalid ZIP member."
      end
    end
  end
end

require_relative "formats/metadata"
require_relative "formats/nuget"
require_relative "formats/wheel"
require_relative "formats/vsix"
