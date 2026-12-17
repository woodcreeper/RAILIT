require "test_helper"

class NativeRuntimeTest < ActiveSupport::TestCase
  setup { @session = Rea::Session.new(absolute: true) }

  test "streaming strings across block boundaries and split Unicode characters" do
    bytes = ("A" * 65_534 + "☃β🎵\0TEST\n").b + "Café Noël".encode("UTF-16BE").b
    path = write("sample", bytes)
    record = @session.call("inspect_file_strings", path: path, encodings: %w[utf-8 utf-16le utf-16be])
    assert_equal record, Rea::Evidence.verify!(record)
    results = record.fetch("normalized_result")
    assert_equal Digest::SHA256.hexdigest(bytes), results.dig("artifact", "sha256")
    first = results["strings"].first
    assert_equal [65_537, 65_543, true, "A" * 256], first.values_at("length", "byte_length", "value_truncated", "value")
    assert_includes results["strings"].pluck("value"), "Café Noël"
    partial = @session.call("inspect_file_strings", path: path, offset: 65_535, length: 8, min_length: 1)
    assert_equal ["β🎵", "both"], partial.dig("normalized_result", "strings", 0).values_at("value", "window_edge")
    assert_raises(Rea::Error) { @session.call("inspect_file_strings", path: path, encodings: ["utf-8", "utf-8"]) }
    assert_raises(Rea::Error) { @session.call("inspect_file_strings", path: path, offset: bytes.size + 1) }
  end

  test "UTF-16 scans both byte alignments, including a pair across blocks" do
    bytes = "\0".b * 65_535 + "Olé !!!".encode("UTF-16LE").b
    strings = Rea::FileStrings.call(write("wide", bytes), encodings: %w[utf-16le utf-16be]).dig("normalized_result", "strings")
    assert_equal [65_534, 65_535], strings.pluck("offset")
    assert_equal ["Olé !!!", "Olé !!!"], strings.pluck("value")
  end

  test "malformed UTF-8 prefixes end runs without reporting a window cut" do
    ["e080", "eda0", "f49080", "f08f80", "e282"].each do |tail|
      bytes = "ABC".b + [tail].pack("H*") + "\0"
      path = write("prefix.bin", bytes)
      result = @session.call("inspect_file_strings", path: path, min_length: 1, encodings: ["utf-8"], length: bytes.size - 1)
      row = result.dig("normalized_result", "strings").sole
      assert_equal "ABC", row["value"]
      assert_equal(tail == "e282", row["window_edge"] == "end")
    end
  end

  test "a file-strings summary retains samples and the next page starts at its indexed row" do
    path = write("names", 330.times.map { |i| "item #{i}\n" }.join)
    result = @session.call("inspect_file_strings", path: path, detail: "summary")
    projection = Rea::Evidence.verify!(result)["normalized_result"]
    assert_equal Rea::Evidence.digest(projection.except("view_digest")), projection["view_digest"]
    sample = projection["summary"]
    assert_equal 330, sample["string_count"]
    assert_equal [330, 0], sample["encoding_counts"].pluck("count")
    assert_equal 64, sample["strings"].size
    source = { "kind" => "retained-evidence", "evidence_id" => projection["parent_evidence_id"] }
    page = @session.call("inspect_analysis_view", source: source, view: { "kind" => "file-strings", "offset" => 64 })
    data = Rea::Evidence.verify!(page)["normalized_result"]
    assert_equal "item 64", data.dig("items", 0, "value")
    assert_equal 256, data["items"].size
    assert_equal 320, data.dig("coverage", "next_offset")
    assert_equal sample.except("strings"), data["file_strings"]
    assert_raises(Rea::Error) do
      @session.call("inspect_analysis_view", source: source, view: { "kind" => "file-strings", "offset" => -1 })
    end
  end

  test "only active operations appear in a setting's scope" do
    settings = @session.call("inspect_analysis_settings", operation: "analyze")
    assert_includes settings["settings"].pluck("setting"), "artifact.member_count"
    assert_includes settings["settings"].pluck("setting"), "asar.max_header_bytes"
    assert_empty @session.call("inspect_analysis_settings", operation: "binary_session")["settings"]
    assert_raises(Rea::Error) do
      @session.call("update_analysis_settings", changes: [{ setting: "artifact.member_count", action: "reset", extra: true }])
    end
  end

  test "entropy summaries rank runs, preserve offsets and page both collections" do
    high = (0..255).to_a.pack("C*")
    low = "\0".b * 256
    path = write("regions", (low + high) * 40 + low * 3)
    result = @session.call("inspect_byte_entropy", path: path, block_size: 256, detail: "summary")
    projection = Rea::Evidence.verify!(result)["normalized_result"]
    summary = projection["summary"]
    assert_equal 83, summary["block_count"]
    assert_equal 81, summary["run_count"]
    assert_equal 64, summary["runs"].size
    assert_equal 10, summary["top_runs"].size
    assert_equal [80 * 256, 0, 256], summary["top_runs"].first(3).pluck("offset")
    source = { "kind" => "retained-evidence", "evidence_id" => projection["parent_evidence_id"] }
    view = { "kind" => "byte-entropy", "collection" => "runs", "offset" => 80 }
    page = @session.call("inspect_analysis_view", source: source, view: view)["normalized_result"]
    assert_equal 768, page.dig("items", 0, "length")
    assert_nil page.dig("coverage", "next_offset")
    page = @session.call("inspect_analysis_view", source: source, view: view.merge("collection" => "blocks"))["normalized_result"]
    assert_equal [0, 0, 0], page["items"].pluck("entropy")
    assert_equal Rea::Evidence.digest(page.except("view_digest")), page["view_digest"]
    assert_raises(Rea::Error) do
      @session.call("inspect_analysis_view", source: source, view: view.merge("collection" => "strings"))
    end
  end

  test "CLI uses a bound target without a path and parses integer record selectors" do
    entries = [200, 404].map do |status|
      { request: { method: "GET", url: "https://example.invalid" }, response: { status: status } }
    end
    path = write("notes.har", JSON.generate(log: { version: "1.2", entries: entries }))
    output, err, status = Open3.capture3("bin/rea", "inventory-artifact", "--target", path, "--json")
    assert status.success?, err
    assert_equal path, JSON.parse(output).dig("subject", "local_path")
    output, err, status = Open3.capture3("bin/rea", "inspect-web-network-capture", path, "har", "--record", "1", "--record", "0", "--json")
    assert status.success?, err
    assert_equal [1, 0], JSON.parse(output).dig("normalized_result", "records").pluck("ordinal")
  end

  test "settings are per session and take effect after a successful atomic change" do
    path = write("archive.zip", zip("one" => "1", "two" => "2"))
    settings = @session.call("inspect_analysis_settings", provider: "rea-artifact-graph")
    assert_equal 0, settings["revision"]
    assert_includes settings["settings"].pluck("setting"), "artifact.member_count"
    set = { setting: "artifact.member_count", action: "set", value: 1 }
    result = @session.call("update_analysis_settings", changes: [set], expected_revision: 0)
    assert_equal 1, result["revision"]
    assert_raises(Rea::Error) { @session.call("inventory_artifact", path: path) }
    assert_raises(Rea::Error) { @session.call("update_analysis_settings", changes: [set], expected_revision: 0) }
    reset = set.except(:value).merge(action: "reset")
    assert_raises(Rea::Error) { @session.call("update_analysis_settings", changes: [reset, set]) }
    assert_raises(Rea::Error) { @session.call("update_analysis_settings", changes: [reset, set.merge(setting: "asar.max_header_bytes", value: -1)]) }
    assert_raises(Rea::Error) { @session.call("inventory_artifact", path: path) }
    assert_equal 0, Rea::Session.new.call("inspect_analysis_settings", {})["revision"]
    refute @session.call("update_analysis_settings", changes: [set])["changed"]
    assert_equal 2, @session.call("update_analysis_settings", changes: [reset], expected_revision: 1)["revision"]
    assert @session.call("inventory_artifact", path: path)["evidence_id"]
  end

  test "reset checkpoints both histories atomically and keeps the active target" do
    path = write("app.zip", zip("a" => "ok"))
    @session.call("open_binary", path: path)
    record = @session.call("inventory_artifact", {})
    @session.call("record_unknown", question: "Is the label correct?", domain: "labels", severity: "low")
    assert_raises(Rea::Error) { @session.call("reset_investigation", save_path: path) }
    assert_equal 2, @session.call("binary_session", {}).dig("result", "investigation", "evidence_records")
    checkpoint = File.join(@dir, "notes.json")
    reset = @session.call("reset_investigation", save_path: checkpoint)["result"]
    assert_equal [2, 1, 1, true], reset.values_at("cleared_evidence_records", "cleared_unknown_revisions", "cleared_unknown_heads", "retained_target")
    assert_equal 0, @session.call("binary_session", {}).dig("result", "investigation", "evidence_records")
    assert_equal 1, @session.import(checkpoint)["unknowns_added"]
    assert_equal record, @session.call("inventory_artifact", {})
  end

  test "MCP registry and native invocation work without upstream processes" do
    fixture = write("input.dat", "hello there")
    requests = [
      ["initialize", { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "native-test", version: "1" } }],
      ["tools/call", { name: "inspect_file_strings", arguments: { path: fixture } }],
      ["tools/call", { name: "open_binary", arguments: { path: fixture } }],
      ["tools/call", { name: "set_bookmark", arguments: { address: "0x0", name: "First" } }],
      ["tools/call", { name: "list_bookmarks", arguments: {} }],
      ["tools/call", { name: "inspect_analysis_settings", arguments: { settings: ["artifact.member_count"] } }],
      ["tools/call", { name: "reset_investigation", arguments: {} }]
    ]
    input = requests.each_with_index.map { |(method, params), i| JSON.generate(jsonrpc: "2.0", method: method, id: i, params: params) }
    data, err, status = Open3.capture3("bin/rea", "--mcp", stdin_data: input.join("\n") + "\n")
    assert status.success?, err
    replies = data.lines.map { |line| JSON.parse(line) }.sort_by { |r| r["id"] }
    replies.drop(1).each { |r| assert r.dig("result", "structuredContent"), r.to_s[0, 500] }
    assert_equal "First", replies[4].dig("result", "structuredContent", "normalized_result", 0, "name")
    assert_equal 3, replies[6].dig("result", "structuredContent", "result", "cleared_evidence_records")
  end
end
