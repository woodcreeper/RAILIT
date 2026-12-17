require_relative "apple/bundle"
require_relative "apple/keyed_archive"
require_relative "apple/ips"
require_relative "apple/interface_builder"
require_relative "apple/asset_catalog"

module Rea
  module Apple
    NAMES = %w[open_bundle_resources inspect_keyed_archive inspect_apple_ips decode_interface_builder inspect_asset_catalog].freeze
    UNKNOWN = { "identity" => { "kind" => "unknown", "reason" => "not-observed" }, "name" => nil, "local_path" => nil }.freeze

    def self.call(name, args)
      return Ips.new(args).inspect_file(args["path"]) if name == "inspect_apple_ips"
      path = Rea.path(args["path"])
      bundle = Bundle.new(path, args["resource_root"]) if File.directory?(path)
      if name == "open_bundle_resources"
        raise Error, "Choose a local app bundle." unless bundle
        return { "result" => bundle.root }
      end
      if bundle && args["expected_sha256"]
        Analysis.new.call(path, operation: "inventory_artifact", expected_sha256: args["expected_sha256"])
      end
      active = args["resource_root"] || args["expected_sha256"]
      parameters = args.except("path", "resource_root", "expected_sha256", "archive", "detail")
      parameters["input_path"] = args["path"] unless active
      parameters["path"] = args["archive"] if args["archive"]
      case name
      when "decode_interface_builder", "inspect_asset_catalog"
        raise Error, "Choose a local app bundle." unless bundle
        reader = name == "decode_interface_builder" ? InterfaceBuilder : AssetCatalog
        result = reader.new(bundle, args).read
      when "inspect_keyed_archive"
        if bundle
          relative = args["archive"]
          path = bundle.file(relative)
        else
          relative = File.basename(path)
          unless [nil, ".", relative].include?(args["archive"])
            raise Error, "A standalone archive only accepts its own basename."
          end
        end
        bytes = Rea.read(path, limit: Plist::MAX_INPUT)
        if !bundle && args["expected_sha256"] && Digest::SHA256.hexdigest(bytes) != args["expected_sha256"]
          raise Error, "Target changed since open_binary."
        end
        archive = KeyedArchive.new(bytes)
        result = archive.project(relative, args)
      else raise Error, "Unsupported Apple metadata operation."
      end
      if bundle
        subject = UNKNOWN
        locations = []
        result.merge!("target_sha256" => nil, "resource_root" => bundle.root)
      else
        subject = Evidence.subject(path, archive.sha, "plist")
        locations = [{ "kind" => "artifact-path", "path" => relative }]
        result["target_sha256"] = archive.sha
      end
      record = Evidence.create(subject, name, result, parameters: parameters, provider: Inventory::PROVIDER,
        authority: bundle ? "analyst-inference" : "shipped-artifact",
        locations: locations, limitations: result["limitations"], confidence: "observed")
      record["caller_input_path"] = args["path"] unless active
      record
    end

    def self.limit(args, key, default, maximum, minimum = 1)
      value = args.fetch(key, default)
      raise Error, "Choose #{key} between #{minimum} and #{maximum}." unless value.is_a?(Integer) && value.between?(minimum, maximum)
      value
    end
  end
end
