require "test_helper"

class WebScriptTest < ActiveSupport::TestCase
  setup do
    @session = Rea::Session.new(absolute: true)
    FileUtils.cp_r(Rails.root.join("examples/script-export/."), @dir)
    @path = File.join(@dir, "manifest.json")
    @script = File.join(@dir, "files/modules/main.js")
    @request = { "manifest_path" => @path, "script_index" => 0 }
    @manifest = JSON.parse(File.read(@path))
  end

  def script(text)
    File.write(@script, text)
    @manifest.dig("scripts", 0, "content").merge!("bytes" => text.bytesize, "sha256" => Digest::SHA256.hexdigest(text))
    File.write(@path, JSON.generate(@manifest))
  end

  def trace(name, args)
    record = @session.call(name, @request.merge(args))
    Rea::Evidence.verify!(record).fetch("normalized_result")
  end

  def location(map = nil, line: 2, column: 13, **options)
    file = map ? write("app.js.map", JSON.generate(map)) : "#{@script}.map"
    trace("trace_web_source_location", { "source_map" => { "path" => file, "url" => "https://example.test/modules/main.js.map" },
      "generated_position" => { "line" => line, "column" => column } }.merge(options))
  end

  def modules(**args)
    trace("trace_web_module_imports", args)
  end

  test "exported examples bind a module to a candidate and a map to an embedded TypeScript location" do
    row = modules["imports"].sole
    assert_equal "static-import", row["kind"]
    assert_equal "https://example.test/modules/notes.js", row.dig("resolution", "url")
    assert_equal 1, row.fetch("captured_candidates").sole["script_index"]
    point = location
    assert_equal 49, point["generated_offset"]
    match = point.fetch("matches").sole
    assert_equal ["label", "https://example.test/src/main.ts"], match.values_at("name", "resolved_url")
    assert_equal [2, 13, 49, "verified-in-embedded-text"], match["original_position"].values_at("line", "column", "offset", "content_position")
    assert_equal "unknown", point["execution"]
    assert_includes match.dig("content", "text"), "notes: string[]"
    assert_equal 2, @session.call("get_evidence_bundle", {})["records"].size
  end

  test "module positions use UTF-16 and computed specifiers are never evaluated" do
    script("// 🐦\r\nexport * from './notes.js#ref'; import('lib/util'); import(window.moduleName); import('other');")
    map = { "path" => write("imports.json", '{"imports":{"lib/":"./packages/"}}'), "base_url" => "https://example.test/app/" }
    result = modules(import_map: map)["imports"]
    assert_equal %w[re-export dynamic-import dynamic-import dynamic-import], result.pluck("kind")
    assert_equal [21, 2, 14], result[0]["start"].values_at("offset", "line", "column")
    assert_equal "'./notes.js#ref'", result[0]["expression"]
    assert_equal "response-url-without-fragment", result[0]["captured_candidates"].sole.fetch("match")
    assert_equal "https://example.test/app/packages/util", result[1].dig("resolution", "url")
    assert_equal "computed-specifier", result[2].dig("resolution", "reason")
    assert_equal "rejected", result[3].dig("resolution", "state")
    assert_equal ["unknown"], result.pluck("execution").uniq
  end

  test "indexed maps keep equal-position ties, generated-only segments and earlier line matches" do
    script("🦅\r\ncode\nend")
    leaf = { version: 3, sources: ["alpha.ts"], sourcesContent: ["🐦x"], mappings: "AAAE,A", ignoreList: [0] }
    map = { version: 3, sections: [
      { offset: { line: 0, column: 0 }, map: { version: 3, sources: ["unused"], mappings: "" } },
      { offset: { line: 1, column: 2 }, map: leaf }
    ] }
    result = location(map, line: 3, column: 0)
    assert_equal 9, result["generated_offset"]
    assert_equal({ "line" => 2, "column" => 2 }, result.dig("lookup", "matched_generated_position"))
    assert_equal %w[mapped generated-only], result["matches"].pluck("state")
    match = result["matches"].first
    assert_equal [[1], 1, true], match.values_at("section_path", "flattened_source_index", "ignored")
    assert_equal 2, match.dig("original_position", "offset")
    assert_empty location(map, line: 1, column: 2)["matches"]
    assert_raises(Rea::Error) { location(map, line: 1, column: 3) }
  end

  test "bad encodings, positions, unsupported sections and limit failures leave no records" do
    leaf = { version: 3, sources: ["index.ts"], mappings: "AAAA,CAAC" }
    %w[? g AAB ACAC D].each { |encoded| assert_raises(Rea::Error) { location(leaf.merge(mappings: encoded)) } }
    assert_raises(Rea::Error) { location(leaf, line: 20) }
    assert_raises(Rea::Error) { location(leaf, source_map_limits: { "decoded_segments" => 1 }) }
    assert_raises(Rea::Error) { location(leaf, source_map_limits: { "output_bytes" => 16 }) }
    assert_raises(Rea::Error) { location(leaf, source_map_limits: { "map_bytes" => 10 }) }
    assert_raises(Rea::Error) { location({ version: 3, sections: [{ offset: { line: 0, column: 0 }, url: "other.map" }] }) }
    assert_empty @session.call("get_evidence_bundle", {})["records"]
  end

  test "the local manifest cannot redirect the script lookup or silently substitute another file" do
    assert_raises(Rea::Error) { modules(import_map: { "path" => "relative.json", "base_url" => "https://example.test/" }) }
    assert_raises(Rea::Error) { modules(script_index: -1) }
    File.write(@script, "changed")
    assert_raises(Rea::Error) { modules }
    assert_raises(Rea::Error) { location }
    script("restored")
    File.rename(@script, File.join(@dir, "elsewhere"))
    File.symlink(File.join(@dir, "elsewhere"), @script)
    assert_raises(Rea::Error) { modules }
    @manifest.dig("scripts", 0, "content")["relative_path"] = "../elsewhere"
    File.write(@path, JSON.generate(@manifest))
    assert_raises(Rea::Error) { modules }
  end
end
