require "json"
require "open3"

class Catalog
  def initialize(*flags)
    @command = [File.expand_path("../bin/rea", __dir__), *flags]
  end

  def read
    help, status = Open3.capture2(*@command, "--help")
    abort "Could not read #{@command.join(" ")} --help" unless status.success?
    commands = section(help, "Commands")
    abort "No commands in #{@command.join(" ")} --help" if commands.empty?
    result = { "CLI commands" => commands, "CLI names" => commands | section(help, "Integrations") }
    connect do
      result["MCP tools"] = names("tools")
      result["MCP prompts"] = names("prompts")
    end
    result
  end

  def connect
    Open3.popen2(*@command, "--mcp") do |input, output, child|
      @input, @output, @id = input, output, 0
      request("initialize", protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "parity", version: "1" })
      input.puts JSON.generate(jsonrpc: "2.0", method: "notifications/initialized")
      yield self
      input.close
      abort "MCP discovery failed for #{@command.join(" ")}" unless child.value.success?
    end
  end

  def call(name, **arguments)
    result = request("tools/call", name: name, arguments: arguments)
    abort "#{name} failed on #{@command.join(" ")}: #{result.dig("content", 0, "text")}" if result["isError"]
    result.fetch("structuredContent")
  end

  private

  def section(help, title)
    block = help.split(/^#{title}:?\n/, 2).last if help.match?(/^#{title}:?$/)
    block.to_s.lines.take_while { |line| line.start_with?("  ") }.filter_map { |line| line[/^  ([a-z][a-z0-9-]*)\s/, 1] }.uniq
  end

  def request(method, params)
    @id += 1
    @input.puts JSON.generate(jsonrpc: "2.0", id: @id, method: method, params: params)
    while (line = @output.gets)
      response = JSON.parse(line)
      next unless response["id"] == @id
      abort "#{method} failed for #{@command.join(" ")}: #{response["error"]["message"]}" if response["error"]
      return response.fetch("result")
    end
    abort "#{@command.join(" ")} closed before answering #{method}."
  end

  def names(kind)
    entries = []
    cursors = {}
    cursor = nil
    loop do
      page = request("#{kind}/list", cursor ? { cursor: cursor } : {})
      entries.concat(page.fetch(kind).map { |item| item.fetch("name") })
      cursor = page["nextCursor"]
      break unless cursor
      abort "Repeated cursor in #{kind}/list" if cursors[cursor]
      cursors[cursor] = true
    end
    entries.uniq
  end
end
