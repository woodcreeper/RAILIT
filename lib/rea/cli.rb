require "optparse"
require "tempfile"

module Rea
  class CLI
    ALIASES = { "compare" => "compare_bundles", "evidence-import" => "import_evidence_bundle",
                "evidence-export" => "import_evidence_bundle" }.freeze

    def run(argv)
      started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      command = argv.shift
      case command
      when nil, "help", "-h", "--help" then return help
      when "version", "--version", "-v" then puts VERSION; return 0
      when "setup"
        puts JSON.pretty_generate(mcpServers: { railit: { command: RbConfig.ruby, args: [File.expand_path($PROGRAM_NAME), "mcp"] } })
        return 0
      when "doctor"
        %w[zip sqlite3 oxc mcp].each { |lib| require lib }
        puts JSON.pretty_generate(version: VERSION, ruby: RUBY_VERSION, sqlite: SQLite3::SQLITE_VERSION,
          oxc: Oxc.oxc_version, tools: Session::TOOLS.size)
        return 0
      when "mcp", "--mcp"
        raise Error, "MCP only supports stdio." unless argv.empty?
        require_relative "server"
        Server.start
        return 0
      end
      name = ALIASES.fetch(command, command.tr("-", "_"))
      _, props, = Session::TOOLS.fetch(name) { raise Error, "Unknown command. Run bin/rea --help." }
      path_key = (props.keys & %i[path input_path]).first unless name == "inspect_evidence_bundle"
      args = {}
      parser = options(command, path_key, props, args)
      parser.parse!(argv)
      return 0 if @help
      session = Session.new
      session.import(@bundle) if @bundle
      if path_key
        args[path_key] = argv.shift
        @output = argv.shift || raise(Error, "Choose an output file.") if command == "evidence-export"
      elsif name == "compare_bundles"
        args = { "left" => argv.shift, "right" => argv.shift }
      elsif props.any? && (name != "get_evidence_bundle" || argv.any?)
        args = request(argv.shift)
      end
      raise Error, "Unexpected arguments." unless argv.empty?
      result = session.call(name, args)
      save(@output, session.call("get_evidence_bundle", {})) if @output
      puts(@json ? JSON.generate(result) : JSON.pretty_generate(result))
      if @timings
        elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - started
        warn JSON.generate(rea_timings: { version: 1, command_ms: (elapsed * 1000).round })
      end
      0
    rescue Error, SystemCallError, JSON::JSONError, OptionParser::ParseError, LoadError => e
      warn JSON.generate(error: e.message)
      1
    end

    private

    def help
      puts "bin/rea COMMAND [PATH | JSON | -] [--json] [--evidence-output FILE]\n\nCommands"
      Session::TOOLS.each { |name, (desc, *)| puts "  %-34s %s" % [name.tr("_", "-"), desc] }
      puts "  mcp                                Start the local stdio server.",
           "  setup                              Print local MCP configuration.",
           "  doctor                             Check the runtime and dependencies.",
           "  evidence-export INPUT OUTPUT       Write a checked bundle to a new file."
      0
    end

    def request(value)
      raise Error, "Supply JSON, a request file or - for stdin." unless value
      return Rea.json($stdin.read) if value == "-"
      Rea.json(value.lstrip.start_with?("{") ? value : Rea.read(Rea.path(value)))
    end

    def options(command, path_key, props, args)
      OptionParser.new do |o|
        o.banner = "bin/rea #{command} #{path_key ? "PATH" : "REQUEST"}"
        o.on("--json") { @json = true }
        o.on("--format FORMAT", %w[json]) { @json = true }
        o.on("--timings") { @timings = true }
        o.on("--evidence-output PATH") { |path| @output = path }
        o.on("--evidence-bundle PATH") { |path| @bundle = path }
        if path_key
          props.except(path_key).each do |key, spec|
            type = spec[:type] == "integer" ? Integer : String
            o.on("--#{key.to_s.tr("_", "-")} VALUE", type) do |value|
              raise Error, "Negative value." if type == Integer && value.negative?
              spec[:type] == "array" ? (args[key] ||= []) << value : args[key] = value
            end
          end
        end
        o.on("-h", "--help") { puts o; @help = true }
      end
    end

    def save(path, value)
      target = Rea.path(path)
      Tempfile.create("rea", File.dirname(target)) do |file|
        file.write(JSON.generate(value))
        file.close
        File.link(file.path, target)
      end
    end
  end
end
