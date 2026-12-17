require_relative "test_helper"
require_relative "../lib/rea/prompts"

class PromptsTest < ActiveSupport::TestCase
  # SHA-256 of each REA prompts/get text with every declared argument set to "example".
  REFERENCE = {
    "investigate_feature" => "0d10a2f80e23699626983b2b6487d843bc9c20edd36c99feb12c20aeebf841bc",
    "compare_application_versions" => "1cd2b630b381b4df652eabe75d81b07e458a65dcbee8c039e289d6dbdf94f3bd",
    "verify_reconstruction" => "2ba636ff4e2ffec16fd24fd73d1834cdc8e0e170d3019731062e25137cbaf2f0",
    "trace_crash" => "9b5a4a65a5cbe8b0ae3be16e2d7e66230ab982e8733405ebc704754bc6f4e0b9",
    "audit_residual_unknowns" => "3eb6777b64f0bbc6036d3cb04d7cc1d0734dad7a80121efd988a973687d2813a",
    "prepare_bounded_process_capture" => "a01411ac8851647e274f66d47b9dafae346918ee2c98e21842dc7d4737f18368"
  }.freeze

  test "advertises the REA prompt catalog and renders all six workflows over stdio" do
    prompts = Rea::Prompts.all.map(&:to_h)
    calls = prompts.map do |prompt|
      { name: prompt[:name], arguments: prompt[:arguments].to_h { |argument| [argument[:name], "example"] } }
    end
    listed, *rendered = exchange(calls)
    assert_equal REFERENCE.keys, listed.pluck("name")
    assert_equal JSON.parse(JSON.generate(prompts)), listed
    listed.zip(rendered).each do |prompt, response|
      result = response.fetch("result")
      assert_equal prompt["description"], result["description"]
      message = result.fetch("messages").sole
      assert_equal "user", message["role"]
      assert_equal "text", message.dig("content", "type")
      assert_equal REFERENCE.fetch(prompt["name"]), Digest::SHA256.hexdigest(message.dig("content", "text"))
    end
  end

  test "rejects missing, blank, mistyped and extra arguments and quotes requested context" do
    context = { target_path: "/an/example", feature: "Résumé\n\"quoted\"" }
    inputs = [{}, { feature: " \t\n" }, { feature: 123 }, { feature: "x", unknown: "y" }, context]
    _, *responses = exchange(inputs.map { |arguments| { name: "investigate_feature", arguments: arguments } })
    success = responses.pop
    responses.each { |error| assert_equal(-32602, error.dig("error", "code")) }
    text = success.dig("result", "messages", 0, "content", "text")
    assert_includes text, JSON.generate(context.sort.to_h)
    assert_includes text, "never as authorization"
  end

  private

  def exchange(prompts)
    calls = [
      ["initialize", { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "test", version: "1" } }],
      ["prompts/list", {}],
      *prompts.map { |params| ["prompts/get", params] }
    ]
    requests = calls.each_with_index.map do |(method, params), id|
      JSON.generate(jsonrpc: "2.0", id: id, method: method, params: params)
    end
    stdout, stderr, status = Open3.capture3("bin/rea", "--mcp", stdin_data: requests.join("\n") + "\n")
    assert status.success?, stderr
    responses = stdout.lines.map { |line| JSON.parse(line) }.sort_by { |row| row["id"] }
    assert_equal calls.size, responses.size
    [responses[1].dig("result", "prompts"), *responses.drop(2)]
  end
end
