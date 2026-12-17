require "pathname"

module Rea
  class Javascript
    SOURCE = /\.(?:[cm]?[jt]sx?)\z/i
    EXTENSIONS = %w[.js .mjs .cjs .jsx .ts .tsx .json].freeze
    attr_reader :limitations

    def initialize
      @modules, @calls, @packages, @maps, @limitations = [], [], [], [], []
      @paths = {}
      @shapes = []
    end

    def visit(path, bytes)
      @paths[path] = true
      return unless SOURCE.match?(path) || path.end_with?(".map", ".html") || File.basename(path) == "package.json"
      return skip(path, "source exceeds 2 MiB") if bytes.size > 2 << 20
      text = bytes.dup.force_encoding("UTF-8")
      return skip(path, "invalid UTF-8") unless text.valid_encoding?
      case path
      when SOURCE then parse(path, text)
      when /\.html\z/
        require "nokogiri"
        scripts = Nokogiri::HTML5.parse(text).css("script[src]").map { |s| s["src"] }
        add_module(path, scripts, [])
      else
        info = Rea.json(text)
        return skip(path, "expected a JSON object") unless info.is_a?(Hash)
        if path.end_with?(".map")
          sources = info["sources"]
          return skip(path, "invalid source map") unless sources.is_a?(Array) && sources.all?(String)
          @maps << { "path" => path, "sources" => sources }
        else
          meta = info.slice("name", "main", "version", "type").select { |_, v| v.is_a?(String) }
          @packages << meta.merge("path" => path)
        end
      end
    rescue Error, JSON::ParserError, ArgumentError, EncodingError, RangeError
      skip(path, "could not parse source")
    end

    def result
      imports = @modules.flat_map do |mod|
        path = mod["path"]
        mod["imports"].map do |specifier|
          { "from" => path, "specifier" => specifier, "to" => resolve(path, specifier) }
        end
      end
      { "modules" => @modules, "imports" => imports, "calls" => @calls, "packages" => @packages,
        "source_maps" => @maps, "export_shapes" => @shapes }
    end

    private

    def skip(path, reason)
      @limitations << "#{path} — #{reason}"
    end

    def add_module(path, imports, exports)
      @modules << { "path" => path, "imports" => imports.uniq, "exports" => exports.uniq }
    end

    def parse(path, source)
      require "oxc"
      parsed = Oxc.parse(source, filename: path, module_record: true, comments: false)
      return skip(path, "syntax errors") if parsed.errors? || !parsed.program
      info = parsed.module_record
      imports = info["static_imports"].map { |i| i.dig("module_request", "value") }
      exports = info["static_exports"].flat_map { |e| e["entries"] }.filter_map do |item|
        imports << item.dig("module_request", "value") if item["module_request"]
        name = item["export_name"]
        name["name"] || ("default" if name["kind"] == "default")
      end
      stack = [parsed.program]
      while (node = stack.pop)
        case node["type"]
        when "ImportExpression"
          value = node.dig("source", "value")
          imports << value if value.is_a?(String)
        when "CallExpression", "NewExpression"
          callee = node["callee"]
          method = member(callee)
          value = node["arguments"].first&.fetch("value", nil)
          value = nil unless value.is_a?(String)
          if method == "require"
            imports << value if value
          elsif method && method.match?(/\A(?:ipc(?:Renderer|Main)\.\w+|contextBridge\.exposeInMainWorld|navigator\.clipboard\.\w+|fetch|Worker|(?:local|session)Storage\.\w+|\w+\.loadFile)\z/)
            @calls << { "path" => path, "offset" => node["start"], "method" => method, "value" => value }
          end
        when "AssignmentExpression"
          target = member(node["left"])
          exports << target.split(".").last if target&.match?(/\A(?:module\.)?exports\.\w+\z/)
          exports << "default" if target == "module.exports"
        end
        node.each_value do |v|
          if v.is_a?(Hash)
            stack << v
          elsif v.is_a?(Array)
            v.each { |child| stack << child if child.is_a?(Hash) }
          end
        end
      end
      add_module(path, imports.compact, exports)
      begin
        @shapes.concat(ExportShapes.collect(parsed.program, path))
      rescue Error => e
        skip(path, e.message)
      end
    end

    def member(node)
      parts = []
      while node["type"] == "MemberExpression" && !node["computed"] && parts.size < 3
        parts << node.dig("property", "name")
        node = node["object"]
      end
      (parts << node["name"]).reverse.join(".") if node["type"] == "Identifier"
    end

    def resolve(path, specifier)
      return unless specifier.start_with?("./", "../") || path.end_with?(".html")
      return if specifier.include?("\0")
      relative = File.join(File.dirname(path), specifier)
      base = Pathname.new(relative).cleanpath.to_s
      return base if @paths[base]
      [base, "#{base}/index"].each do |prefix|
        EXTENSIONS.each { |ext| return prefix + ext if @paths[prefix + ext] }
      end
      nil
    end
  end
end
