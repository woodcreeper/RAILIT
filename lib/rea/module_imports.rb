module Rea
  class ModuleImports
    KINDS = { "ImportDeclaration" => "static-import", "ExportAllDeclaration" => "re-export",
      "ExportNamedDeclaration" => "re-export", "ImportExpression" => "dynamic-import" }.freeze
    LIMITATIONS = [
      "Ruby URI resolution covers ordinary HTTP(S) URLs and unscoped import maps. Browser-specific resolution may differ.",
      "Computed imports and bundler identifiers remain unresolved. Candidate URLs do not establish runtime loading."
    ].freeze

    def initialize(url, scripts, map_file, map)
      @url, @file = http_url(url), map_file
      @imports = {}
      if @file
        @base = http_url(@file["base_url"])
        unless map.is_a?(Hash) && (map.keys - ["imports"]).empty? && map["imports"].is_a?(Hash) &&
            map["imports"].size <= 4096 && map["imports"].all? { |k, v| !k.empty? && (v.is_a?(String) || v.nil?) }
          raise Error, "Supply an unscoped imports object with at most 4096 entries."
        end
        map["imports"].each { |k, v| @imports[url_like?(k) ? URI.join(@base, k).to_s : k] = v }
      end
      @prefixes = @imports.keys.select { |k| k.end_with?("/") }.sort_by { |k| -k.size }
      @candidates = Hash.new { |h, key| h[key] = [] }
      scripts.each_with_index { |script, i| @candidates[script["url"]] << [i, script] }
      @remaining = 16 << 20
    rescue URI::Error
      raise Error, "Invalid module or import-map URL."
    end

    def trace(text)
      require "oxc"
      raise Error, "Module exceeds 2 MiB." if text.bytesize > 2 << 20
      parsed = Oxc.parse(text, filename: "module.mjs", comments: false)
      success = !parsed.errors? && parsed.program
      entries = success ? references(parsed.program) : []
      positions = locations(text, entries.flat_map { |_, node| node.values_at("start", "end") })
      rows = entries.map do |kind, node|
        from, to = node.values_at("start", "end")
        literal = node["value"] if node["type"] == "Literal" && node["value"].is_a?(String)
        if node["type"] == "TemplateLiteral" && node["expressions"].empty?
          literal = node.dig("quasis", 0, "value", "cooked")
        end
        resolution = resolve(literal)
        row = { "kind" => kind, "expression" => text.byteslice(from...to), "specifier" => literal,
          "start" => positions[from], "end" => positions[to], "resolution" => resolution,
          "captured_candidates" => candidates(resolution["url"]), "execution" => "unknown" }
        raise Error, "Module report exceeds 16 MiB." if (@remaining -= JSON.generate(row).bytesize).negative?
        row
      end
      { "parser" => { "state" => success ? "parsed" : "unparseable",
          "diagnostics" => success ? [] : ["Oxc could not parse the selected ES module."],
          "location_units" => "UTF-16 offsets and columns; one-based lines" },
        "engine" => rows.any? { |row| row["specifier"] } ? { "id" => "ruby-uri", "version" => URI::VERSION } : nil,
        "imports" => rows, "import_map" => @file, "diagnostics" => [], "limitations" => LIMITATIONS }
    end

    private

    def references(root)
      rows, stack = [], [root]
      while (node = stack.pop)
        if (kind = KINDS[node["type"]]) && node["source"]
          raise Error, "Too many module references." if rows.size >= 8192
          rows << [kind, node["source"]]
        end
        node.each_value do |child|
          stack << child if child.is_a?(Hash)
          child.each { |item| stack << item if item.is_a?(Hash) } if child.is_a?(Array)
        end
      end
      rows.sort_by { |_, node| node["start"] }
    end

    # Oxc reports byte offsets. Walk all requested boundaries in one pass.
    def locations(text, offsets)
      line, column, units, last = 1, 0, 0, 0
      offsets.uniq.sort.to_h do |at|
        chunk = text.byteslice(last...at)
        length = chunk.encode("UTF-16LE").bytesize / 2
        units += length
        pieces = chunk.split(SourceMap::ENDING, -1)
        if pieces.size > 1
          line += pieces.size - 1
          column = pieces.last.encode("UTF-16LE").bytesize / 2
        else
          column += length
        end
        last = at
        [at, { "line" => line, "column" => column, "offset" => units }]
      end
    end

    def http_url(url)
      raise Error, "Supply an HTTP(S) importer or map URL." unless url.is_a?(String)
      uri = URI.parse(url)
      raise Error, "Expected an HTTP(S) URL." unless uri.is_a?(URI::HTTP) && uri.host
      uri
    end

    def url_like?(name)
      name.start_with?("/", "./", "../") || name.match?(/\A[A-Za-z][A-Za-z0-9+.-]*:/)
    end

    def resolve(name)
      return { "state" => "unknown", "reason" => "computed-specifier" } unless name
      key = url_like?(name) ? URI.join(@url, name).to_s : name
      prefix = @imports.key?(key) ? key : @prefixes.find { |k| key.start_with?(k) }
      url = if prefix
        target = @imports[prefix]
        return rejected unless target && url_like?(target)
        mapped = URI.join(@base, target).to_s
        if prefix != key
          return rejected unless mapped.end_with?("/")
          expanded = URI.join(mapped, key.delete_prefix(prefix)).to_s
          return rejected unless expanded.start_with?(mapped)
          mapped = expanded
        end
        mapped
      elsif url_like?(name)
        key
      end
      return rejected unless url && URI.parse(url).is_a?(URI::HTTP) && URI.parse(url).host
      { "state" => "resolved", "url" => url }
    rescue URI::Error, ArgumentError
      rejected
    end

    def rejected = { "state" => "rejected", "message" => "No HTTP(S) module URL resolved from this specifier." }

    def candidates(url)
      return [] unless url
      entries = @candidates.fetch(url, [])
      if url.include?("#")
        responses = @candidates.fetch(url.partition("#").first, []).select { |_, s| s.dig("source", "kind") == "scenario-response" }
        entries = (entries + responses).sort_by(&:first)
      end
      entries.map do |i, script|
        { "script_index" => i, "script" => script,
          "match" => script["url"] == url ? "exact-reported-url" : "response-url-without-fragment" }
      end
    end
  end
end
