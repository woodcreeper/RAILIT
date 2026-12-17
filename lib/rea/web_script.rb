module Rea
  # A saved manifest is untrusted. Resolve only the selected relative script,
  # never the capture path, declared output directory, URLs or map sources.
  class WebScript
    NAMES = %w[trace_web_module_imports trace_web_source_location].freeze
    CONTEXT = %w[capture_sha256 capture_path capture_kind capture_completeness source_evidence_id].freeze
    LIMITATIONS = [
      "The selected script matches its manifest digest and size. Other entries are historical declarations.",
      "No URL was fetched and no application code was executed. Runtime behavior and deployment authenticity remain unknown."
    ].freeze

    def self.call(name, args)
      require "uri"
      new(args).trace(name)
    rescue KeyError, IndexError, TypeError, NoMethodError, EncodingError, RangeError
      raise Error, "Malformed script export or trace request."
    end

    def initialize(args)
      @args = args
      text, @manifest = load_text(args.fetch("manifest_path"), 32 << 20)
      data = Rea.json(text)
      index = args.fetch("script_index")
      unless data.is_a?(Hash) && %w[page-inspection browser-scenario].include?(data["capture_kind"]) &&
          (CONTEXT - data.keys).empty? && data["capture_completeness"].is_a?(Hash) &&
          (data["capture_sha256"].nil? || Evidence::SHA.match?(data["capture_sha256"])) &&
          (data["source_evidence_id"].nil? || Evidence::ID.match?(data["source_evidence_id"])) &&
          data["output_directory"].is_a?(String) && index.is_a?(Integer) &&
          (@scripts = data["scripts"]).is_a?(Array) && index.between?(0, @scripts.size - 1) &&
          @scripts.all? { |s| s.is_a?(Hash) && s["url"].is_a?(String) && s["source"].is_a?(Hash) && s["content"].is_a?(Hash) }
        raise Error, "Select an exported script by manifest and zero-based index."
      end
      @manifest.merge!(data.slice(*CONTEXT)).merge!("reported_output_directory" => data["output_directory"])
      @script = @scripts[index]
      content = @script["content"]
      raise Error, "No exported script bytes for this entry." unless content["state"] == "exported"
      path = script_path(content.fetch("relative_path"))
      @text, @source = load_text(path, 16 << 20)
      unless @source["sha256"] == content["sha256"] && @source["bytes"] == content["bytes"]
        raise Error, "Script size or SHA-256 differs from the selected manifest."
      end
      @source.merge!("script_index" => index, "script" => @script)
    end

    def trace(name)
      paths = [@source["path"], @manifest["path"]]
      if name == "trace_web_source_location"
        selection = @args.fetch("source_map")
        validate_pair(selection, "url")
        decoder = SourceMap.new(@args)
        map, file = load_text(selection["path"], decoder.map_limit)
        result = decoder.trace(@text, map, selection["url"])
        result["source_map"] = file.merge("url" => selection["url"], "association" => "caller-selected")
        result["source_map_sha256"] = file["sha256"]
        paths << file["path"]
        raw = { "source_map_text" => map }
      else
        if @args.key?("import_map")
          selection = @args["import_map"]
          validate_pair(selection, "base_url")
          text, file = load_text(selection["path"], 4 << 20)
          file["base_url"] = selection["base_url"]
          import_map = Rea.json(text)
          paths << file["path"]
        end
        importer = @args.fetch("importer_url", @script["url"])
        result = ModuleImports.new(importer, @scripts, file, import_map).trace(@text)
        result["importer"] = { "url" => importer, "basis" => @args.key?("importer_url") ? "caller-selected" : "reported-source-url" }
      end
      result.merge!("manifest" => @manifest, "source" => @source)
      result["limitations"] += LIMITATIONS
      Evidence.create(Evidence.subject(@source["path"], @source["sha256"], "file"), name, result,
        parameters: @args, raw_result: raw, authority: "historical-reference", limitations: result["limitations"],
        locations: paths.map { |path| { "kind" => "artifact-path", "path" => path } }, links: [@manifest["source_evidence_id"]].compact)
    end

    private

    def validate_pair(pair, key)
      unless pair.is_a?(Hash) && pair.keys.sort == ["path", key].sort && pair[key].is_a?(String) && !pair[key].empty?
        raise Error, "Supply path and #{key}."
      end
    end

    def load_text(path, limit)
      path = Rea.path(path)
      bytes = Rea.read(path, limit: limit).force_encoding("UTF-8")
      raise Error, "Expected UTF-8." unless bytes.valid_encoding?
      [bytes, { "path" => path, "sha256" => Digest::SHA256.hexdigest(bytes), "bytes" => bytes.bytesize }]
    end

    def script_path(relative)
      unless relative.is_a?(String) && !relative.empty? && !relative.match?(/[\\:\0]/) &&
          relative.split("/", -1).none? { |part| ["", ".", ".."].include?(part) }
        raise Error, "Expected a relative script path inside the export."
      end
      root = File.realpath(File.dirname(@manifest["path"]))
      path = File.join(root, "files", relative)
      raise Error, "Script links are not supported." unless File.realpath(path) == path
      File.join(File.dirname(@manifest["path"]), "files", relative)
    end
  end
end
