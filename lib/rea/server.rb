require "mcp"

module Rea
  module Server
    def self.start
      session = Session.new(absolute: true)
      tools = Session::TOOLS.map do |name, (description, properties, required)|
        schema = { type: "object", properties: properties, required: required, additionalProperties: false }
        MCP::Tool.define(name: name, description: description, input_schema: schema,
          annotations: { read_only_hint: true, destructive_hint: false, open_world_hint: false }) do |server_context:, **args|
          result = session.call(name, Rea.json(JSON.generate(args)))
          MCP::Tool::Response.new([{ type: "text", text: JSON.generate(result) }], structured_content: result)
        rescue Error, SystemCallError, JSON::JSONError => e
          MCP::Tool::Response.new([{ type: "text", text: e.message }], error: true)
        end
      end
      server = MCP::Server.new(name: "railit", version: VERSION, tools: tools)
      MCP::Server::Transports::StdioTransport.new(server).open
    end
  end
end
