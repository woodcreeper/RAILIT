require "test_helper"

class WebExportTest < ActiveSupport::TestCase
  setup do
    @output = File.join(@dir, "scripts")
    @url = "https://example.test/app/"
  end

  def export(data, output: @output, inline: false)
    args = inline ? { "capture" => data } : { "capture_path" => write("capture.json", JSON.generate(data)) }
    record = Rea::Session.new(absolute: true).call("export_web_scripts", args.merge("output_directory" => output))
    Rea::Evidence.verify!(record)
  end

  test "saved page scripts preserve module layout, digests and the traceable manifest" do
    doc = page([@url + "index.mjs", @url + "notes.js"])
    doc["scripts"]["items"][0]["source"]["artifact"] = artifact("import './notes.js';")
    record = export(doc)
    result = record["normalized_result"]
    assert_equal "rea.web-script-export", record["predicate_type"]
    assert_equal "historical-reference", record["authority"]
    assert_equal Digest::SHA256.file(File.join(@dir, "capture.json")).hexdigest, result["capture_sha256"]
    manifest = result.dig("manifest", "path")
    assert_equal Digest::SHA256.file(manifest).hexdigest, result.dig("manifest", "sha256")
    assert_equal result.except("manifest"), JSON.parse(File.read(manifest))
    root = result.dig("analysis_input", "input_path")
    rows = result["scripts"].pluck("content")
    assert_equal ["url-path", "url-path"], rows.pluck("layout")
    assert_equal "import './notes.js';", File.read(File.join(root, rows.first["relative_path"]))
    trace = Rea::Session.new(absolute: true).call("trace_web_module_imports", manifest_path: manifest, script_index: 0)
    assert_equal 1, trace.dig("normalized_result", "imports", 0, "captured_candidates", 0, "script_index")
  end

  test "collisions, traversal, inline sources and URL variants use isolated filenames" do
    urls = [@url + "a.js", @url + "a.js/child.js", @url + "a.js", @url + "../outside.js", @url + "%2e%2e/outside.js",
      @url + "variant.js?", "", "file:///etc/example.js", @url + "COM1.js", @url + "unsafe\\file.js"]
    result = export(page(urls))["normalized_result"]
    rows = result["scripts"].pluck("content")
    assert_equal [Rea::WebExport::COLLISION] * 3, rows.first(3).pluck("layout_reason")
    assert_equal ["isolated"], rows.pluck("layout").uniq
    assert_equal urls.size, rows.pluck("relative_path").uniq.size
    rows.each do |row|
      assert_match %r{\Aisolated/source-\d+-[a-f0-9]{64}\.js\z}, row["relative_path"]
      assert File.file?(File.join(@output, "files", row["relative_path"]))
    end
    refute File.exist?(File.join(@dir, "outside.js"))
  end

  test "scenario records match transaction and event identities and preserve response bytes" do
    data = scenario
    result = export(data)["normalized_result"]
    row = result["scripts"].first
    assert_equal "browser-scenario", result["capture_kind"]
    assert_equal [1, 2, 200], row["source"].values_at("request_sequence", "response_sequence", "status")
    assert_equal "hello\0".b, File.binread(File.join(@output, "files", row.dig("content", "relative_path")))
    assert_equal true, row.dig("content", "redacted")
    assert_includes result["limitations"], Rea::WebExport::PROVENANCE
    data["events"]["items"] << data["events"]["items"][1].merge("sequence" => 4)
    limited = export(data, output: File.join(@dir, "other"))["normalized_result"]
    assert_nil limited["analysis_input"]
    assert_equal "ambiguous-transaction", limited.dig("scripts", 0, "content", "reason")
  end

  test "verified inline sources are linked and unavailable bodies do not create placeholder files" do
    doc = page([@url + "omitted.js", @url + "other.js"])
    doc["scripts"]["items"][0]["source"] = { "included" => false, "reason" => "not retained" }
    doc["scripts"]["items"][1]["language"] = "WebAssembly"
    subject = { "identity" => { "kind" => "unknown", "reason" => "not-observed" }, "name" => nil, "local_path" => nil }
    evidence = Rea::Evidence.create(subject, "inspect_web_page", doc)
    record = export(evidence, inline: true)
    assert_equal [evidence["evidence_id"]], record["evidence_links"]
    assert_equal ["manifest.json"], Dir.children(@output)
    assert_nil record.dig("normalized_result", "capture_path")
    assert_equal %w[source-not-included unsupported-language], record.dig("normalized_result", "scripts").map { |r| r.dig("content", "reason") }
    evidence["normalized_result"]["limitations"] << "tampered"
    assert_raises(Rea::Error) { export(evidence, inline: true, output: File.join(@dir, "other")) }
  end

  test "rejects invalid bytes, mismatched transactions, existing destinations and symlinks" do
    data = scenario
    data["events"]["items"][2]["body"]["content"] = "!"
    assert_raises(Rea::Error) { export(data) }
    data = scenario
    data["events"]["items"][2]["transaction_id"] = "other"
    assert_raises(Rea::Error) { export(data) }
    data = page([@url + "main.js"])
    data["scripts"]["items"][0]["source"]["artifact"]["sha256"] = "0" * 64
    assert_raises(Rea::Error) { export(data) }
    refute File.exist?(@output)
    data = page([@url + "main.js"])
    assert_raises(Rea::Error) { export(data, output: File.join(@dir, "tmp", "..", "other")) }
    File.symlink(@dir, @output)
    assert_raises(Rea::Error) { export(data) }
    assert_raises(Rea::Error) { export(data, output: File.join(@output, "outside")) }
    Dir.mkdir(File.join(@dir, "inner"))
    assert_raises(Rea::Error) { export(data, output: File.join(@output, "inner", "outside")) }
    refute File.exist?(File.join(@dir, "outside"))
    write("existing/user.txt", "keep")
    assert_raises(Rea::Error) { export(data, output: File.join(@dir, "existing")) }
    assert_equal "keep", File.read(File.join(@dir, "existing/user.txt"))
  end

  test "inconsistent or missing provenance fails before writing anything" do
    doc = page([@url + "notes.js"])
    doc["completeness"]["dropped_events"].delete("scripts")
    assert_raises(Rea::Error) { export(doc) }
    doc = scenario
    doc["completeness"]["missing_sections"] << "network"
    assert_raises(Rea::Error) { export(doc) }
    doc = scenario
    doc["events"]["items"][1]["status"] = 0
    assert_raises(Rea::Error) { export(doc) }
    refute File.exist?(@output)
  end

  test "a failed manifest write rolls back files and directories already created" do
    interrupted = Class.new(Rea::WebExport) do
      private

      def write_file(path, bytes, digest)
        raise Rea::Error, "Interrupted" if File.basename(path) == "manifest.json"
        super
      end
    end
    path = write("capture.json", JSON.generate(page([@url + "main.js"])))
    error = assert_raises(Rea::Error) { interrupted.call("export_web_scripts", "capture_path" => path, "output_directory" => @output) }
    assert_equal "Interrupted", error.message
    refute File.exist?(@output)
    assert File.file?(path)
  end

  private

  def artifact(text)
    { "text" => text, "charset" => "utf-8", "media_type" => "text/javascript", "bytes" => text.bytesize,
      "sha256" => Digest::SHA256.hexdigest(text) }
  end

  def page(urls)
    complete = { "status" => "complete_within_window", "conditions" => ["complete_within_window"], "policy_filtered_sections" => [],
      "attach_limited_sections" => [], "truncated_sections" => [], "unavailable_sections" => [], "excluded" => [],
      "dropped_events" => Rea::WebExport::DROP_COUNTS.index_with(0) }
    rows = urls.map.with_index do |url, i|
      data = artifact("export const note = #{i};")
      { "url" => url, "script_key" => "scr_#{data['sha256']}", "frame_id" => nil, "language" => "JavaScript", "is_module" => true,
        "source_map_url" => nil, "source" => { "included" => true, "artifact" => data } }
    end
    { "completeness" => complete, "limitations" => [], "scripts" => { "total" => rows.size, "items" => rows } }
  end

  def scenario
    complete = { "status" => "complete", "equality_eligible" => true, "missing_sections" => [], "truncated_sections" => [] }
    request = { "transaction_id" => "req-1", "sequence" => 1, "kind" => "request", "resource_type" => "script",
      "url" => { "url" => @url + "main.js" } }
    response = { "transaction_id" => "req-1", "sequence" => 2, "kind" => "response", "status" => 200 }
    body = { "state" => "captured", "content" => ["hello\0"].pack("m0"), "encoding" => "base64", "bytes" => 6,
      "sha256" => Digest::SHA256.hexdigest("hello\0"), "representation" => "playwright-response-body-bytes",
      "media_type" => "text/javascript", "redacted" => true }
    content = { "kind" => "network-content", "sequence" => 3, "phase" => "response", "source_event_sequence" => 2,
      "transaction_id" => "req-1", "body" => body }
    { "completeness" => complete, "limitations" => [], "events" => { "items" => [request, response, content] } }
  end
end
