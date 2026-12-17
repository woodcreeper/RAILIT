require_relative "formats"

module Rea
  module Packages
    class Reader < Formats::Reader
      def initialize(operation, args)
        @operation = operation
        @args = args.except("detail")
        super(@args, Rea.path(args.fetch("path")))
      end

      def call
        bytes = Rea.read(@path, limit: limit("max_file_bytes", *self.class::FILE_BYTES))
        sha = Digest::SHA256.hexdigest(bytes)
        @artifact = { "path" => @path, "sha256" => sha, "bytes" => bytes.bytesize }
        result = parse(bytes)
        result["artifact"] = @artifact
        result["limitations"] = @limitations
        evidence(Evidence.subject(@path, sha, @subject_format || "file"), result)
      end

      private

      def escape(key) = key.gsub("~", "~0").gsub("/", "~1")
      def string(value) = value.is_a?(String) ? value : nil

      def limit(key, default, maximum, minimum = 1)
        value = @args.fetch(key, default)
        raise Error, "Invalid #{key}." unless value.is_a?(Integer) && value.between?(minimum, maximum)
        value
      end

      def evidence(subject, result, authority: "shipped-artifact", provider_id: @operation.sub("inspect_", "rea-").tr("_", "-"))
        provider = { "id" => provider_id, "name" => self.class::NAME, "version" => "1" }
        locations = [{ "kind" => "artifact-path", "path" => @path }]
        if @ranges
          @ranges.each { |start, size| locations << { "kind" => "file-offset-range", "start" => start, "end" => start + size } }
        elsif @artifact && !@predicate
          locations << { "kind" => "file-offset-range", "start" => 0, "end" => @artifact["bytes"] || @artifact["header_length"] }
        end
        record = Evidence.create(subject, @operation, result, authority: authority,
          parameters: @args.merge("path" => @path), provider: provider, predicate_type: @predicate || "rea.analysis",
          confidence: "observed", locations: locations, limitations: @limitations, caller_input_path: @args["path"])
        record.delete("caller_input_path") if @operation == "inspect_cargo_manifest"
        record
      end
    end
  end
end

require_relative "packages/deb"
require_relative "packages/cargo"
require_relative "packages/oci"
require_relative "packages/api"
require_relative "packages/model"
require_relative "packages/beam"
require_relative "packages/kernel_config"

module Rea
  module Packages
    READERS = { "inspect_deb_package" => Deb, "inspect_cargo_manifest" => Cargo, "inspect_oci_image_layout" => Oci,
      "inspect_api_contract" => Api, "inspect_model_artifact" => Model, "inspect_erlang_beam" => Beam,
      "inspect_kernel_build_config" => KernelConfig }.freeze
    NAMES = READERS.keys.freeze

    def self.call(name, args)
      READERS.fetch(name).new(name, args).call
    end
  end
end
