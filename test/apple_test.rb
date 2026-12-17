require_relative "test_helper"

class AppleTest < ActiveSupport::TestCase
  setup do
    @session = Rea::Session.new(absolute: true)
    @app = File.join(@dir, "Notes.app")
    write("Notes.app/Contents/Info.plist", "<plist><dict><key>CFBundleName</key><string>Notes</string></dict></plist>")
    @relative = "Contents/Resources/Main.nib"
    @nib = write("Notes.app/#{@relative}", <<~XML)
      <plist version="1.0"><dict>
        <key>$archiver</key><string>NSKeyedArchiver</string>
        <key>$top</key><dict><key>root</key>#{uid(1)}<key>other</key>#{uid(0)}</dict>
        <key>$objects</key><array>
          <string>$null</string>
          <dict><key>$class</key>#{uid(3)}<key>title</key>#{uid(2)}<key>self</key>#{uid(1)}
            <key>NSSubviews</key><array>#{uid(4)}</array></dict>
          <string>Notes</string>
          <dict><key>$classname</key><string>NSWindow</string></dict>
          <dict><key>$class</key>#{uid(5)}<key>label</key><string>Save</string></dict>
          <dict><key>$classname</key><string>NSButton</string></dict>
          <dict><key>$class</key>#{uid(7)}<key>NSSource</key>#{uid(4)}<key>NSDestination</key>#{uid(1)}
            <key>NSLabel</key><string>save:</string></dict>
          <dict><key>$classname</key><string>NSNibControlConnector</string></dict>
        </array>
      </dict></plist>
    XML
  end

  def uid(id)
    "<dict><key>CF$UID</key><integer>#{id}</integer></dict>"
  end

  def inspect_record(operation, **args)
    record = @session.call(operation, args)
    Rea::Evidence.verify!(record).fetch("normalized_result")
  end

  test "reports IPS 309 crash metadata and recorded symbols with exact integers and no live joins" do
    body = { procName: "Notes", pid: 2**61 + 1, faultingThread: 0, termination: { code: 0x8badf00d },
             threads: [{ threadState: { x: [{ value: 12 }], fp: 512 }, frames: [
               { imageIndex: 0, imageOffset: 16, symbol: "save" }, { imageIndex: 99 }
             ] }], usedImages: [{ uuid: "a" * 32, source: "P", arch: "arm64", base: 2**61 }] }
    path = write("notes.ips", %Q({"bug_type":"309"}\n#{JSON.generate(body)}))
    report = inspect_record("inspect_apple_ips", path: path)
    assert_equal((2**61 + 1).to_s, report.dig("process", "pid", "decimal"))
    assert_equal "watchdog", report.dig("classification", "matches", 0, "rule")
    assert_equal "0x2000000000000010", report.dig("threads", 0, "frames", 0, "runtime_address", "hex")
    assert_equal "save", report.dig("threads", 0, "frames", 0, "recorded_symbol")
    assert_equal "partial", report.dig("coverage", "status")
    assert_equal 2, report.dig("coverage", "registers")
    assert_nil report["join"]
    assert_raises(Rea::Error) { inspect_record("inspect_apple_ips", path: path, max_frames: 1) }
    assert_raises(Rea::Error) { inspect_record("inspect_apple_ips", path: path, max_integer_text_bytes: 1) }
    assert_raises(Rea::Error) { inspect_record("inspect_apple_ips", path: write("other.ips", "{\"bug_type\":\"0\"}\n{}")) }
  end

  test "archive pagination preserves original IDs and shared or cyclic UID edges" do
    @session.call("open_binary", path: @nib)
    page = inspect_record("inspect_keyed_archive", root: "root", offset: 1, limit: 1)
    assert_equal ["root"], page["roots"].keys
    assert_equal 8, page["total_objects"]
    assert_equal 2, page["next_offset"]
    assert_equal "NSWindow", page.dig("objects", 0, "class_name")
    assert_equal "unknown-class", page.dig("objects", 0, "status")
    assert_equal 1, page["references"].find { |edge| edge["path"] == ["self"] }["target"]
    assert_raises(Rea::Error) { inspect_record("inspect_keyed_archive", root: "missing") }
    File.binwrite(@nib, "<plist><dict/></plist>")
    assert_raises(Rea::Error) { inspect_record("inspect_keyed_archive") }
  end

  test "binary keyed plist UIDs remain indices even for unresolved targets" do
    records = ["\xd3\x01\x02\x03\x04\x05\x06", "Y$archiver", "X$objects", "T$top",
      "\x5f\x10\x0fNSKeyedArchiver", "\xa1\x07", "\xd1\x08\x09", "U$null", "Troot", "\x80\x01"]
    bytes = +"bplist00".b
    offsets = records.map { |object| pos = bytes.size; bytes << object.b; pos }
    table = bytes.size
    bytes << offsets.pack("C*") << [1, 1, records.size, 0, table].pack("x6CCQ>3")
    graph = inspect_record("inspect_keyed_archive", path: write("archive.plist", bytes))
    assert_equal "binary-plist", graph["archive_format"]
    assert_equal "unresolved", graph.dig("references", 0, "status")
    assert_equal 1, graph.dig("references", 0, "target")
  end

  test "resource session reads bundle metadata and reports the archived UI hierarchy and actions" do
    root = @session.call("open_bundle_resources", path: @app).fetch("result")
    assert_equal "contents", root["layout"]
    assert_nil root["executable_sha256"]
    assert_equal "Notes", inspect_record("inspect_plist").dig("bundle", "name")
    graph = inspect_record("decode_interface_builder")
    assert_equal root, graph["resource_root"]
    assert_equal 1, graph.dig("documents", 0, "connection_count")
    assert_equal %w[Notes Save], graph.dig("graph", "nodes").select { |n| %w[view control].include?(n["kind"]) }.pluck("name")
    assert_equal 3, graph.dig("graph", "edges").count { |e| e["relation"] == "target_action" }
    assert inspect_record("decode_interface_builder", max_objects: 2).dig("graph", "truncated")
    assert_empty inspect_record("inspect_asset_catalog")["catalogs"]
    assert_equal root, inspect_record("inspect_keyed_archive", path: @relative)["resource_root"]
    @session.call("close_binary", {})
    assert_raises(Rea::Error) { inspect_record("decode_interface_builder") }
  end

  test "relative selection stays inside the active app and never follows links" do
    @session.call("open_bundle_resources", path: @app)
    File.symlink(@nib, File.join(@app, "shortcut.plist"))
    ["../other", "shortcut.plist", @nib].each do |name|
      assert_raises(Rea::Error) { inspect_record("inspect_keyed_archive", path: name) }
    end
    assert_equal "unknown", inspect_record("inspect_asset_catalog").dig("catalog_coverage", "status")
  end
end
