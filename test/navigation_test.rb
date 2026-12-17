require "test_helper"

class NavigationTest < ActiveSupport::TestCase
  setup do
    @session = Rea::Session.new(absolute: true)
    @path = write("lesson.elf", elf)
    @session.call("open_binary", path: @path)
  end

  def call(tool, **args)
    result = @session.call(tool, args)
    return result["result"] if result.key?("result")
    Rea::Evidence.verify!(result).fetch("normalized_result")
  end

  test "symbol inventory, lookup and a declared function extent" do
    assert_equal ["lesson.elf"], call("list_documents")
    assert_equal "lesson.elf", call("current_document")
    assert_equal "0x1080", call("current_address")
    assert_equal "render_note", call("current_procedure")
    assert_equal "0x1080", call("procedure_address", procedure: "render_note")
    assert_equal "render_note", call("address_name")
    assert_equal "render_note", call("list_names").first["value"]
    assert_equal call("list_procedures"), call("search_procedures", pattern: "NOTE")
    assert_empty call("search_procedures", pattern: "NOTE", case_sensitive: true)
    assert_equal 8, call("procedure_info", procedure: "0x1080")["length"]
    assert call("resolve_containing_procedure", address: "0x1087")["found"]
    refute call("resolve_containing_procedure", address: "0x1088")["found"]
    assert_equal "render_note", call("get_navigation_context")["procedure"]
    assert_equal 1, call("binary_overview")["procedure_count"]
    assert_equal "0x1200", call("list_segments").first["end"]
    assert_raises(Rea::Error) { call("search_procedures", pattern: "(", mode: "regex") }
    assert_raises(Rea::Error) { call("current_address", document: "other") }
  end

  test "explicitly mapped byte reads, input validation and text inventory paging" do
    assert_equal "0x1081", call("next_address")
    assert_equal "0x107f", call("prev_address")
    assert_equal "0x1082", call("goto_address", address: "0x1082")
    assert_equal "0x1082", call("current_address")
    assert_equal 130, call("address_to_file_offset", address: "0x1082")["file_offset"]
    assert_equal "7465", call("read_bytes", address: "0x1082", length: 2)["bytes_hex"]
    assert_equal false, call("read_bytes", address: "0x11ff", length: 2)["complete"]
    assert_raises(Rea::Error) { call("read_bytes", address: "0x1200") }
    assert_raises(Rea::Error) { call("read_bytes", address: "-1") }
    assert_equal "note.txt", call("search_strings", pattern: "^note", mode: "regex").first["value"]
    result = @session.call("list_strings", detail: "summary")
    page = @session.call("inspect_analysis_view", source: result.dig("delivery", "source"), view: { "kind" => "native-inventory", "limit" => 1 })
    assert_equal ["note.txt"], page.dig("normalized_result", "rows").pluck("value")
  end

  test "annotations are private, reversible and scoped to the selected document" do
    old = File.binread(@path)
    here = "0x1080"
    assert call("set_address_name", address: here, name: "draw")
    assert_equal "draw", call("address_name", address: here)
    assert_equal({ here => true, "0x4000" => false }, call("set_addresses_names", names: { here => "paint", "0x4000" => "invalid" }))
    assert call("set_bookmark", address: here, name: "First")
    assert call("set_bookmark", address: here)
    assert_equal "First", call("list_bookmarks").first["name"]
    assert call("set_comment", address: here, comment: "ordinary")
    assert call("set_inline_comment", address: here, comment: "inline")
    assert_equal "ordinary", call("comment")
    assert_equal "inline", call("inline_comment")
    assert_equal "paint", call("inspect_address_context", address: here).dig("name", "value")
    assert call("unset_bookmark", address: here)
    assert_empty call("list_bookmarks")
    assert call("set_comment", address: here, comment: "")
    assert_nil call("comment")
    assert_equal old, File.binread(@path)
    call("close_binary")
    assert_raises(Rea::Error) { call("current_document") }
    call("open_binary", path: @path)
    assert_nil call("inline_comment")
    assert_equal "render_note", call("address_name")
  end

  test "session-derived names, comments and bookmarks retain their origin in views" do
    names = @session.call("list_names", {})
    assert_equal "shipped-artifact", names["authority"]
    call("set_address_name", address: "0x1080", name: "draft")
    call("set_comment", address: "0x1080", comment: "from this session")
    call("set_bookmark", address: "0x1080", name: "start")
    %w[address_name list_names current_procedure comment list_bookmarks].each do |operation|
      assert_equal "analyst-inference", @session.call(operation, {})["authority"]
    end
    assert_equal "analyst-inference", @session.call("list_names", detail: "summary").dig("summary", "authority")
    call("set_address_name", address: "0x1080", name: "")
    assert_equal names, @session.call("list_names", {})
  end

  test "search matches beyond a truncated preview for both encodings" do
    text = "☃" * 260 + "summit"
    wide = ("é" * 270 + "shore").encode("UTF-16LE").b
    path = write("text.dat", text.b + "\0\0" + wide)
    call("open_binary", path: path)
    row = call("search_strings", pattern: "summit").sole
    assert_equal "☃" * 256, row["value"]
    assert row["value_truncated"]
    assert_equal text.bytesize, row.dig("string", "byte_length")
    row = call("search_strings", pattern: "éSHORE$", mode: "regex").sole
    assert_equal "é" * 256, row["value"]
    assert row["value_truncated"]
    assert_equal wide.size, row.dig("string", "byte_length")
    assert_empty call("search_strings", pattern: "☃$", mode: "regex")
  end

  test "automatic byte summaries include digest and exact 128-byte preview" do
    bytes = "sample" * 800
    call("open_binary", path: write("read.txt", bytes))
    @session.call("update_analysis_settings", changes: [{ setting: "delivery.agent_result_budget_bytes", action: "set", value: 4096 }])
    result = @session.call("read_bytes", address: "0x0", length: bytes.size + 1)
    preview = result.dig("summary", "normalized_result", "summary")
    assert_equal [bytes.size + 1, bytes.size, false, 128], preview.values_at("requested_bytes", "returned_bytes", "complete", "preview_bytes")
    assert_equal bytes.byteslice(0, 128).unpack1("H*"), preview["preview_hex"]
    assert_equal Digest::SHA256.hexdigest(bytes), preview["bytes_sha256"]
  end

  test "a changed source is rejected before snapshot and a cached snapshot keeps its original bytes" do
    File.binwrite(@path, "one")
    assert_raises(Rea::Error) { call("current_document") }
    call("open_binary", path: @path)
    assert_equal "0x0", call("current_address")
    File.binwrite(@path, "two")
    assert_equal "one".unpack1("H*"), call("read_bytes", address: "0x0")["bytes_hex"]
  end

  test "Mach-O and PE mapping metadata, malformed extents and empty data" do
    mach = [0xfeedfacf, 0x100000c, 0, 2, 1, 72, 0, 0, 25, 72].pack("V*") +
      "__TEXT".ljust(16, "\0") + [4096, 104, 0, 104].pack("Q<4") + [7, 5, 0, 0].pack("V4")
    image = Rea::Image.new(mach)
    assert_equal 4096, image.entry
    assert_equal 5, image.regions.first.flags
    pe = "MZ".b.ljust(512, "\0")
    pe[60, 4] = [64].pack("V")
    pe[64, 8] = "PE\0\0".b + [0x8664, 1].pack("v2")
    pe[84, 2] = [112].pack("v")
    pe[88, 2] = [0x20b].pack("v")
    pe[104, 4] = [4096].pack("V")
    pe[112, 8] = [8192].pack("Q<")
    pe[148, 4] = [256].pack("V")
    pe[200, 5] = ".data"
    pe[212, 12] = [4096, 256, 256].pack("V3")
    assert_equal 256, Rea::Image.new(pe).locate(12288).file_offset(12288)
    assert_raises(Rea::Error) { Rea::Image.new(pe.byteslice(0, 300)) }
    assert_empty Rea::Image.new("".b).regions
  end

  private

  # Synthetic ELF64 with one load region, one function symbol and no executable content.
  def elf
    bytes = "\x7fELF\x02\x01\x01".b.ljust(512, "\0")
    bytes[16, 48] = [2, 62, 1, 0x1080, 64, 160, 0, 64, 56, 1, 64, 3, 0].pack("vvVQ<3Vv6")
    bytes[64, 56] = [1, 4, 0, 0x1000, 0, 512, 512, 4096].pack("V2Q<6")
    bytes[128, 8] = "note.txt"
    bytes[224, 64] = [0, 2, 0, 0, 352, 48, 2, 0, 8, 24].pack("V2Q<4V2Q<2")
    bytes[288, 64] = [0, 3, 0, 0, 416, 24, 0, 0, 1, 0].pack("V2Q<4V2Q<2")
    bytes[376, 24] = [1, 18, 0, 1, 0x1080, 8].pack("VCCvQ<2")
    bytes[417, 11] = "render_note"
    bytes
  end
end
