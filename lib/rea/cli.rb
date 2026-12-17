require "optparse"
require_relative "output"
require_relative "target"

module Rea
  class CLI
    ALIASES = { "compare" => "compare_bundles", "evidence-import" => "import_evidence_bundle",
                "evidence-export" => "import_evidence_bundle" }.freeze
    BUILTINS = { "setup" => "Print local MCP configuration.", "doctor" => "Check the runtime and dependencies.",
                 "mcp" => "Start the local stdio server." }.freeze
    FLAGS = { occurrence_ids: "occurrence-id", columns: "column", record_ordinals: "record",
      sensitive_values: "sensitive-value" }.freeze

    def run(argv)
      @started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      @args, @output = {}, {}
      parser = options
      parser.order!(argv)
      @command = @mcp ? "mcp" : argv.shift
      if @command == "help"
        @help = true
        @command = argv.shift
      end
      @version = true if @command == "version"
      @name = ALIASES.fetch(@command) { @command&.tr("-", "_") }
      tool = Session::TOOLS[@name]
      configure(parser, tool) if tool
      parser.parse!(argv)
      if @llms
        return manifest(tool)
      elsif @help || (!@version && !@command)
        puts tool ? parser : help(parser)
      elsif @version
        @output[:format] ? emit(version_info) : puts(VERSION)
      elsif @schema
        raise Error, "Choose a command with a schema." unless tool
        emit(schema(@name).merge("globals" => globals))
      elsif BUILTINS.key?(@command)
        raise Error, "Unexpected arguments." unless argv.empty?
        builtin
      else
        raise Error, "Unknown command. Run bin/rea --help." unless tool
        execute(argv)
      end
      0
    rescue Error, SystemCallError, JSON::JSONError, OptionParser::ParseError, LoadError => e
      error = { "code" => "invalid_request", "message" => e.message }
      if @output[:format] == "jsonl"
        puts JSON.generate("$rea" => "jsonl/v1", "type" => "error", "ok" => false, "result" => error)
      elsif @output[:full]
        puts JSON.generate(ok: false, error: error, meta: { command: @command, duration: "#{elapsed}ms" })
      else
        warn JSON.generate(error: e.message)
      end
      1
    end

    private

    def execute(argv)
      if @name == "inspect_sqlite_database" && @output[:columns] && !%w[csv tsv].include?(@output[:format])
        (@args[:columns] ||= []).concat(@output.delete(:columns).split(",").map(&:strip))
      end
      if @bound && !@target
        @target = argv.shift || raise(Error, "Choose an input file.")
        @args[:symbols] = argv.shift(argv.size) if @name == "demangle_swift"
      elsif @path_key
        @args[@path_key] = argv.shift if argv.any?
        @args[:format] ||= argv.shift if @name == "inspect_web_network_capture" && argv.any?
        @args[:output_directory] = argv.shift if @name == "export_web_scripts" && argv.any?
        if @name == "inspect_keyed_archive" && argv.any?
          @resources = @args[:path]
          @args[:path] = argv.shift
        end
        if @command == "evidence-export"
          @destination = argv.shift || raise(Error, "Choose an output file.")
        end
      elsif @name == "compare_bundles"
        @args = { left: argv.shift, right: argv.shift }
      elsif @request && (argv.any? || @required.any?)
        @args = request(argv.shift)
      end
      raise Error, "Unexpected arguments." unless argv.empty?
      session = Session.new
      session.import(@bundle) if @bundle
      session.call("open_bundle_resources", path: @resources) if @resources
      session.call("open_binary", path: @target) if @target
      result = session.call(@name, @args)
      rendered = render(result)
      if @destination
        bundle = session.call("get_evidence_bundle", {})
        Target.publish(Rea.path(@destination), JSON.generate(bundle, rfc8785: true))
      end
      puts rendered unless rendered.empty?
      warn JSON.generate(rea_timings: { version: 1, command_ms: elapsed }) if @timings
    end

    def builtin
      case @command
      when "setup"
        emit({ "mcpServers" => { "railit" => { "command" => RbConfig.ruby, "args" => [File.expand_path($PROGRAM_NAME), "mcp"] } } }, "json")
      when "doctor"
        %w[zip sqlite3 oxc mcp tomlrb chunky_png xz].each { |lib| require lib }
        emit({ "version" => VERSION, "ruby" => RUBY_VERSION, "sqlite" => SQLite3::SQLITE_VERSION,
          "oxc" => Oxc.oxc_version, "tools" => Session::TOOLS.size }, "json")
      when "mcp"
        raise Error, "MCP only supports stdio." unless @output.empty? && !@timings && !@destination && !@bundle
        require_relative "server"
        Server.start
      end
    end

    def version_info
      { "name" => "railit", "version" => VERSION, "runtime" => { "id" => RUBY_ENGINE, "version" => RUBY_VERSION },
        "platform" => RbConfig::CONFIG["host_os"], "architecture" => RbConfig::CONFIG["host_cpu"] }
    end

    def elapsed
      ((Process.clock_gettime(Process::CLOCK_MONOTONIC) - @started) * 1000).round
    end

    def render(value, default = "toon")
      Output.render(value, command: @command || "rea", duration_ms: elapsed, format: default, **@output)
    end

    def emit(value, default = "toon")
      puts render(value, default)
    end

    def help(parser)
      commands = Session::TOOLS.transform_keys { |key| key.tr("_", "-") }.transform_values(&:first)
      commands.merge!(BUILTINS)
      commands["compare LEFT RIGHT"] = commands.fetch("compare-bundles")
      commands["evidence-import PATH"] = commands.fetch("import-evidence-bundle")
      commands["evidence-export INPUT OUTPUT"] = "Write a checked bundle to a new file."
      [parser, "  bin/rea --compat COMMAND [OPTIONS]  Use the separately configured REA engine.",
        "", "Commands", *commands.sort.map { |name, desc| "  %-34s %s" % [name, desc] }].join("\n")
    end

    def request(value)
      raise Error, "Supply JSON, a request file or - for stdin." unless value
      return Rea.json($stdin.read) if value == "-"
      Rea.json(value.lstrip.start_with?("{") ? value : Rea.read(Rea.path(value)))
    end

    def options
      OptionParser.new do |o|
        o.require_exact = true
        o.banner = "bin/rea COMMAND [PATH | JSON | -] [OPTIONS]"
        o.on("--target FILE", "Open a local document for this operation") { |value| @target = value }
        o.on("--json", "Print compact JSON") { @output[:format] = "json" }
        o.on("--format FORMAT", Output::FORMATS, Output::FORMATS.join(", ")) { |format| @output[:format] = format }
        o.on("--filter-output PATHS", "Select fields or slices, e.g. normalized_result.blocks[0,5]") { |paths| @output[:filter] = paths }
        o.on("--columns NAMES", "Comma-separated CSV or TSV fields") { |names| @output[:columns] = names }
        o.on("--full-output", "Include command and duration") { @output[:full] = true }
        o.on("--token-count", "Estimate the token count of the rendered output") { @output[:token_count] = true }
        %i[token_limit token_offset].each do |key|
          o.on("--#{key.to_s.tr("_", "-")} N", "Page TOON or Markdown by estimated tokens") { |value| @output[key] = number(value) }
        end
        o.on("--timings", "Write command timings to stderr") { @timings = true }
        o.on("--evidence-output PATH", "Save complete evidence in a new file") { |path| @destination = path }
        o.on("--evidence-bundle PATH", "Load saved evidence before running the command") { |path| @bundle = path }
        o.on("--schema", "Show command input schema") { @schema = true }
        o.on("--llms", "List commands for agents") { @llms ||= :index }
        o.on("--llms-full", "List commands and input schemas") { @llms = :full }
        o.on("--mcp", "Start the local stdio server") { @mcp = true }
        o.on("-v", "--version") { @version = true }
        o.on("-h", "--help") { @help = true }
      end
    end

    def path_key(name, props)
      (props.keys & %i[path input_path capture_path]).first unless name == "inspect_evidence_bundle"
    end

    def number(value)
      if value.match?(/\A[0-9]+\z/)
        number = Integer(value, 10)
        return number if number < 2**53
      end
      raise Error, "Use a decimal integer between 0 and #{2**53 - 1}."
    end

    def configure(parser, tool)
      description, props, @required = tool
      @path_key = path_key(@name, props)
      @bound = Darwin::NAMES.include?(@name) && !@path_key
      @request = !@path_key && props.any? && @name != "compare_bundles"
      usage = if @name == "compare_bundles" then " LEFT RIGHT"
      elsif @name == "demangle_swift" then " PATH SYMBOL..."
      elsif @bound then " PATH"
      elsif @name == "inspect_keyed_archive" then " PATH [ARCHIVE]"
      elsif @name == "inspect_web_network_capture" then " PATH FORMAT"
      elsif @name == "export_web_scripts" then " CAPTURE_PATH OUTPUT_DIRECTORY"
      elsif @command == "evidence-export" then " INPUT OUTPUT"
      elsif @path_key then @required.include?(@path_key.to_s) ? " PATH" : " [PATH]"
      elsif @request then @required.any? ? " REQUEST" : " [REQUEST]"
      else ""
      end
      parser.banner = "bin/rea #{@command}#{usage} [OPTIONS]\n#{description}"
      return unless @path_key || @bound
      props.except(@path_key, :symbols).each do |key, spec|
        flag = FLAGS.fetch(key) { key.to_s.tr("_", "-") }
        if key == :format
          parser.on("--input-format FORMAT", "--contract-format FORMAT", String) { |value| @args[key] = value }
          next
        end
        if spec[:type] == "boolean"
          parser.on("--#{flag}[=BOOLEAN]", TrueClass) { |value| @args[key] = value }
          next
        end
        flags = ["--#{flag} VALUE"]
        flags << "--#{key.to_s.tr("_", "-")} VALUE" if %i[record_ordinals sensitive_values].include?(key)
        parser.on(*flags, String, spec[:description].to_s) do |value|
          case spec[:type]
          when "array"
            value = number(value) if spec.dig(:items, :type) == "integer"
            (@args[key] ||= []) << value
          when "integer" then @args[key] = number(value)
          when "object" then @args[key] = Rea.json(value)
          else @args[key] = value
          end
        end
      end
    end

    def object(properties, required = [])
      { "type" => "object", "properties" => properties, "required" => required, "additionalProperties" => false }
    end

    def globals
      object({ "timings" => { "default" => false, "description" => "Write measured command timing to stderr.", "type" => "boolean" } }, ["timings"])
    end

    def schema(name)
      description, props, required = Session::TOOLS.fetch(name)
      result = {}
      if (path = path_key(name, props))
        positional = name == "inspect_web_network_capture" ? [path, :format] : [path]
        result["args"] = object(props.slice(*positional), positional.select { |key| required.include?(key.to_s) })
        fields = props.except(*positional).transform_keys do |key|
          FLAGS.fetch(key, key.to_s).gsub(/[-_](.)/) { $1.upcase }
        end
        fields["evidence_output"] = { type: "string", description: "Save complete evidence in a new file." }
        result["options"] = object(fields)
      elsif name == "compare_bundles"
        result["args"] = object(props, required)
      elsif props.any?
        input = { type: "string", description: description, contentMediaType: "application/json", contentSchema: object(props, required) }
        result["args"] = object({ "inputJson" => input }, required.any? ? ["inputJson"] : [])
      end
      # Session schemas also serve MCP, where the SDK expects symbol keys.
      JSON.parse(JSON.generate(result))
    end

    def manifest(tool)
      raise Error, "Unknown command." if @command && !tool
      commands = (tool ? [@name] : Session::TOOLS.keys.sort).map do |name|
        entry = { "name" => name.tr("_", "-"), "description" => Session::TOOLS[name].first }
        entry["schema"] = schema(name) if @llms == :full || @output.empty?
        entry
      end
      if @output.any?
        emit("version" => "incur.v1", "commands" => commands, "globals" => globals)
      elsif @llms == :full
        puts commands.map { |entry| command_reference(entry) }.join("\n\n")
      else
        puts "# rea\n\n| Command | Description |\n|---------|-------------|"
        commands.each do |entry|
          args = entry.dig("schema", "args")
          suffix = args&.fetch("properties")&.keys&.map { |key| args["required"].include?(key) ? " <#{key}>" : " [#{key}]" }
          puts "| `rea #{entry["name"]}#{suffix&.join}` | #{entry["description"]} |"
        end
        puts "\nRun `rea --llms-full` for the full manifest or `rea <command> --schema` for argument details."
      end
      0
    end

    def command_reference(entry)
      lines = ["# rea #{entry["name"]}", "", entry["description"]]
      entry["schema"].each do |section, schema|
        args = section == "args"
        labels = args ? "| Name | Type | Required | Description |" : "| Flag | Type | Default | Description |"
        lines.push("", args ? "## Arguments" : "## Options", "", labels, labels.gsub(/[^|]/, "-"))
        schema["properties"].each do |key, field|
          name = args ? key : "--#{key.gsub(/[A-Z]/) { |letter| "-#{letter.downcase}" }}"
          detail = if args
            schema["required"].include?(key) ? "yes" : "no"
          elsif field.key?("default")
            "`#{field["default"]}`"
          end
          lines << "| `#{name}` | `#{field["type"]}` | #{detail} | #{field["description"]} |"
        end
      end
      lines.join("\n")
    end
  end
end
