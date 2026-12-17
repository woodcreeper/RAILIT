require "test_helper"

class GoBuildTest < ActiveSupport::TestCase
  def inspect_image(bytes, **options)
    record = Rea::Session.new(absolute: true).call("inspect_go_binary", path: write("notes", bytes), detail: "complete", **options)
    Rea::Evidence.verify!(record)["normalized_result"]
  end

  test "embedded compiler and module declarations include original evidence ranges and replacements" do
    body = "path\texample.org/notes\nmod\texample.org/notes\t(devel)\t\ndep\texample.org/lib\tv1\th1:abc\n" \
      "=>\t../lib\t(devel)\t\nbuild\tGOOS=linux\nbuild\t-ldflags=\"-s -w\"\n"
    data = elf(inline(body))
    result = inspect_image(data)
    assert_equal "amd64", result["architecture"]
    assert_equal Digest::SHA256.hexdigest(data), result.dig("artifact", "sha256")
    info = result["build_info"]
    assert_equal 128, info["header_offset"]
    assert_equal "go1.23.4", info["go_version"]
    assert_equal body, info["module_text"]
    mod = info["module"]
    assert mod["complete"]
    assert_equal "../lib", mod.dig("dependencies", 0, "replacement", "path")
    assert_equal ["linux", "-s -w"], mod["settings"].pluck("value")
    offset, size = info["module_location"].values_at("offset", "bytes")
    assert_equal data.byteslice(offset, size), info["module_bytes_base64"].unpack1("m0")
  end

  test "only admitted writable data is searched and missing information stays unknown" do
    assert_nil inspect_image(elf(inline, flags: 5))["build_info"]
    assert_nil inspect_image(elf("x" + inline))["build_info"]
    assert_nil inspect_image(elf("blank"))["build_info"]
    info = inspect_image(elf(inline("unrecognized\tvalue\n\xff\n".b)))["build_info"]
    assert_nil info["module_text"]
    refute info.dig("module", "complete")
    assert_equal ["unrecognized\tvalue"], info.dig("module", "unparsed_lines")
    assert_equal ["/w=="], info.dig("module", "unparsed_line_bytes_base64")
  end

  test "a named ELF section must agree with its mapped offset" do
    names = "\0.shstrtab\0.go.buildinfo\0".b
    data = elf(inline, flags: 4).ljust(576, "\0")
    data[40, 8] = [512].pack("Q<")
    data[60, 4] = [3, 1].pack("v2")
    data << [1, 3, 0, 0, 704, names.size, 0, 0, 1, 0].pack("V2Q<4V2Q<2")
    data << [11, 1, 3, 0x400080, 128, inline.size, 0, 0, 16, 0].pack("V2Q<4V2Q<2") << names
    assert_equal "go1.23.4", inspect_image(data).dig("build_info", "go_version")
    assert_raises(Rea::Error) { inspect_image(data, max_structure_bytes: 128) }
    data[656, 8] = [0x400088].pack("Q<")
    assert_raises(Rea::Error) { inspect_image(data) }
  end

  test "PE and selected Mach-O slices keep offsets in the original file" do
    assert_equal 512, inspect_image(pe(inline)).dig("build_info", "header_offset")
    thin = [0xfeedfacf, 0x0100000c, 0, 2, 1, 72, 0, 0].pack("V8")
    thin << [25, 72].pack("V2") << "__DATA".b.ljust(16, "\0") << [0x100000080, 512, 128, 512, 3, 3, 0, 0].pack("Q<4V4")
    thin = thin.ljust(128, "\0") + inline.ljust(512, "\0")
    fat = [0xcafebabe, 1, 0x0100000c, 0, 4096, thin.size, 12].pack("N7").ljust(4096, "\0") + thin
    assert_equal 128, inspect_image(thin).dig("build_info", "header_offset")
    assert_raises(Rea::Error) { inspect_image(fat) }
    result = inspect_image(fat, architecture: "arm64")
    assert_equal 4096, result.dig("selected_slice", "offset")
    assert_equal 4224, result.dig("build_info", "header_offset")
    assert_equal 4257, result.dig("build_info", "version_location", "offset")
  end

  test "malformed and unsupported records and resource overruns fail explicitly" do
    data = elf(inline)
    assert_raises(Rea::Error) { inspect_image(data, max_input_bytes: 64) }
    assert_raises(Rea::Error) { inspect_image(data, max_build_info_bytes: 7) }
    assert_raises(Rea::Error) { inspect_image(data, max_header_search_bytes: 15) }
    assert_raises(Rea::Error) { inspect_image(data, max_report_bytes: 100) }
    assert_raises(Rea::Error) { inspect_image(data, include_string_literals: true) }
    assert_raises(Rea::Error) { inspect_image(elf(inline.chop)) }
    assert_raises(Rea::Error) { inspect_image(elf(inline("unterminated"))) }
    legacy = inline
    legacy.setbyte(15, 0)
    assert_raises(Rea::Error) { inspect_image(elf(legacy)) }
  end

  private

  def inline(text = "")
    mod = text.empty? ? "".b : Rea::GoBuild::START + text.b + Rea::GoBuild::FINISH
    length = mod.size < 128 ? [mod.size] : [mod.size | 128, mod.size >> 7]
    "\xff Go buildinf:\x08\x02".b.ljust(32, "\0") + "\x08go1.23.4" + length.pack("C*") + mod
  end

  def elf(body, flags: 6)
    header = "\x7fELF\2\1\1".b.ljust(16, "\0") + [2, 62, 1, 0, 64, 0, 0, 64, 56, 1, 64, 0, 0].pack("vvVQ<3Vv6")
    segment = [1, flags, 128, 0x400080, 0, body.size, body.size, 16].pack("V2Q<6")
    (header + segment).ljust(128, "\0") + body
  end

  def pe(body)
    bytes = "MZ".b.ljust(1024, "\0")
    bytes[60, 12] = [64].pack("V") + "PE\0\0".b + [0x8664, 1].pack("v2")
    bytes[84, 6] = [240, 0, 0x20b].pack("v3")
    bytes[112, 16] = [8192, 4096, 512].pack("Q<V2")
    bytes[144, 8] = [8192, 512].pack("V2")
    bytes[196, 4] = [16].pack("V")
    bytes[328, 5] = ".data"
    bytes[336, 16] = [512, 4096, 512, 512].pack("V*")
    bytes[364, 4] = [0xc0000040].pack("V")
    bytes[512, body.size] = body
    bytes
  end
end
