require "mcp"
require_relative "prompts"

module Rea
  module Server
    MODIFIES_STATE = (Navigation::EDITS + %w[update_analysis_settings reset_investigation open_bundle_resources
      open_binary close_binary export_evidence_bundle export_web_scripts extract_artifact record_unknown update_unknown
      import_evidence_bundle verify_reconstruction]).freeze

    def self.start
      session = Session.new(absolute: true)
      tools = Session::TOOLS.map do |name, (description, properties, required)|
        schema = { type: "object", properties: properties, required: required, additionalProperties: false }
        MCP::Tool.define(name: name, description: description, input_schema: schema,
          annotations: { read_only_hint: !MODIFIES_STATE.include?(name),
                         destructive_hint: name == "reset_investigation", open_world_hint: false }) do |server_context:, **args|
          result = session.call(name, Rea.json(JSON.generate(args)))
          MCP::Tool::Response.new([{ type: "text", text: JSON.generate(result) }], structured_content: result)
        rescue Error, SystemCallError, JSON::JSONError => e
          MCP::Tool::Response.new([{ type: "text", text: e.message }], error: true)
        end
      end
      server = MCP::Server.new(name: "railit", version: VERSION, tools: tools, prompts: Prompts.all)
      MCP::Server::Transports::StdioTransport.new(server).open
    end
  end
end
