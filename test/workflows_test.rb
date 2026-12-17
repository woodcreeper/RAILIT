require_relative "test_helper"

class WorkflowsTest < ActiveSupport::TestCase
  test "discovery pages metadata and preserves parent links across bundle export" do
    session = Rea::Session.new
    write("main.js", "export const n = 1;")
    output = session.call("analyze_javascript_application", input_path: @dir, detail: "summary")
    bundle = session.call("get_evidence_bundle", {})
    assert_equal 3, Rea::Evidence.records(bundle).size
    path = write("saved.json", JSON.generate(bundle))
    first = session.call("inspect_evidence_bundle", path: path, detail: "summary", limit: 1)
    assert_equal 1, first.dig("page", "next_offset")
    assert_equal 0, first["missing_direct_links"]
    refute first["records"].first.key?("normalized_result")
    id = output.dig("summary", "normalized_result", "parent_evidence_id")
    links = session.call("get_evidence_bundle", detail: "links", linked_evidence_id: id)
    assert_equal 3, links["matching_records"]
    assert_equal 1, links["matching_links"]
    assert_equal id, links.dig("rows", 0, "linked_evidence_id")
    page = session.call("inspect_analysis_view", source: { "kind" => "evidence-file", "path" => path, "evidence_id" => id },
      view: { "kind" => "inventory", "limit" => 1 })
    assert_equal 2, page.dig("normalized_result", "coverage", "total")
  end

  test "application comparison distinguishes interface changes from edits" do
    write("stable.js", "export const unchanged = 1")
    write("api.js", "export const oldName = 42")
    before = inspect_path(@dir)
    write("stable.js", "export const unchanged = 2")
    write("api.js", "export const newName = 42")
    after = inspect_path(@dir)
    changes = Rea::Views.compare_modules(before, after).dig("normalized_result", "items")
    assert_equal ["api.js"], changes.pluck("path")
    assert_equal ["newName"], changes.dig(0, "exports", "added")
    assert_equal ["oldName"], changes.dig(0, "exports", "removed")
  end

  test "entropy windows retain the whole-file hash and merge adjacent runs" do
    bytes = "head" + "a" * 512 + (0..255).to_a.pack("C*") + "tail"
    path = write("sample.bin", bytes)
    rec = Rea::Entropy.inspect_file(path, block_size: 256, offset: 4, length: 768)
    assert_equal Digest::SHA256.hexdigest(bytes), rec.dig("subject", "identity", "sha256")
    assert_equal [0, 0, 8], rec.dig("normalized_result", "blocks").pluck("entropy")
    assert_equal [512, 256], rec.dig("normalized_result", "runs").pluck("length")
    assert_raises(Rea::Error) { Rea::Entropy.inspect_file(path, block_size: 257) }
    assert_raises(Rea::Error) { Rea::Entropy.inspect_file(path, offset: bytes.size + 1) }
    assert_equal rec, Rea::Evidence.verify!(JSON.parse(JSON.generate(rec)))
  end

  test "evidence and bundle verification detect tampering" do
    rec = inspect_path(write("a.js", "export const x = 1;"))
    bundle = Rea::Evidence.bundle([rec])
    assert_equal [rec], Rea::Evidence.records(bundle)
    assert_raises(Rea::Error) { Rea::Evidence.records(bundle.merge("providers" => [])) }
    rec["normalized_result"]["modules"].clear
    assert_raises(Rea::Error) { Rea::Evidence.records(bundle) }
  end

  test "CLI exports atomically, refuses overwrite and projects saved evidence through stdin" do
    path = write("x", "abcdefghijklmnopqrst")
    target = File.join(@dir, "export.json")
    args = ["bin/rea", "inspect-byte-entropy", path, "--json", "--evidence_output", target]
    out, err, status = Open3.capture3(*args)
    assert status.success?, err
    record = JSON.parse(out)
    assert_equal 4.3219, record.dig("normalized_result", "file_entropy")
    assert_equal [record], Rea::Evidence.records(JSON.parse(File.read(target)))
    refute Open3.capture3(*args).last.success?
    request = { source: { kind: "evidence-file", path: target }, view: { kind: "page", collection: "blocks", limit: 1 } }
    view, err, status = Open3.capture3("bin/rea", "inspect-analysis-view", "-", "--json", stdin_data: JSON.generate(request))
    assert status.success?, err
    assert_equal record["evidence_id"], JSON.parse(view).dig("normalized_result", "parent_evidence_id")
  end

  test "MCP discovery, structured result, retained evidence paging and session isolation" do
    path = write("file", "zero")
    id = Rea::Entropy.inspect_file(path)["evidence_id"]
    source = { kind: "retained-evidence", evidence_id: id }
    args = { source: source, view: { kind: "page", collection: "blocks" } }
    calls = [
      ["initialize", { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "test", version: "1" } }],
      ["tools/list", {}],
      ["tools/call", { name: "inspect_byte_entropy", arguments: { path: path } }],
      ["tools/call", { name: "inspect_analysis_view", arguments: args }],
      ["tools/call", { name: "inspect_byte_entropy", arguments: { path: "relative" } }]
    ]
    lines = calls.each_with_index.map { |(method, params), i| JSON.generate(jsonrpc: "2.0", method: method, id: i, params: params) }
    out, err, status = Open3.capture3("bin/rea", "mcp", stdin_data: lines.join("\n") + "\n")
    assert status.success?, err
    responses = out.lines.map { |l| JSON.parse(l).fetch("result") }
    assert_equal Rea::Session::TOOLS.keys.sort, responses[1].fetch("tools").pluck("name").sort
    assert_equal JSON.parse(responses[2].dig("content", 0, "text")), responses[2]["structuredContent"]
    assert_equal id, responses[3].dig("structuredContent", "normalized_result", "parent_evidence_id")
    assert responses[4]["isError"]
    assert_raises(Rea::Error) { Rea::Session.new.call("inspect_analysis_view", JSON.parse(JSON.generate(args))) }
  end
end
