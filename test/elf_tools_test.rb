require_relative "test_helper"
require_relative "../lib/rea/elf_tools"

class ElfToolsTest < ActiveSupport::TestCase
  def inspect_elf(tool, path, **options)
    record = Rea::ElfTools.call("inspect_elf_#{tool}", options.transform_keys(&:to_s).merge("path" => path))
    assert_equal record, Rea::Evidence.verify!(record)
    record.fetch("normalized_result")
  end

  test "ELF64 program notes preserve descriptor hashes and bounded GNU and Android metadata" do
    data = note("GNU", 3, "abcd") + note("Android", 1, [30].pack("V"))
    path = write("program.elf", program(data))
    report = inspect_elf("notes", path)
    assert_equal "elf64", report["format"]
    assert_equal "program", report.dig("tables", 0, "kind")
    assert_equal "61626364", report.dig("entries", 0, "gnu", "build_id_hex")
    assert_equal Digest::SHA256.hexdigest("abcd"), report.dig("entries", 0, "descriptor", "sha256")
    assert_equal 30, report.dig("entries", 1, "android", "android_api")
    assert_raises(Rea::Error) { inspect_elf("notes", path, max_entries: 1) }
    assert_raises(Rea::Error) { inspect_elf("notes", path, max_file_bytes: 64) }
    assert_raises(Rea::Error) { inspect_elf("notes", write("short.elf", program(data).chop)) }
  end

  test "big-endian ELF32 section notes use their declared byte order" do
    abi = note("GNU", 1, [0, 3, 2, 1].pack("N*"), "N")
    fdo = note("FDO", 0xcafe1a7e, JSON.generate(name: "sample") + "\0", "N")
    path = write("sample", sections(".note.demo" => abi + fdo))
    report = inspect_elf("notes", path)
    assert_equal "big", report["byte_order"]
    assert_equal ".note.demo", report.dig("tables", 0, "name")
    assert_equal "linux", report.dig("entries", 0, "gnu", "abi_tag", "os_name")
    assert_equal 3, report.dig("entries", 0, "gnu", "abi_tag", "major")
    assert_equal "sample", report.dig("entries", 1, "fdo", "metadata", "name")
  end

  test "embedded paths remain text and only the selected candidate is compared" do
    candidate = program(note("GNU", 3, "abcd"))
    link = "../other\0".ljust(12, "\0") + [Zlib.crc32(candidate)].pack("N")
    path = write("image", sections(".note.id" => note("GNU", 3, "abcd", "N"), ".gnu_debuglink" => link,
      ".gnu_debugaltlink" => "a.debug\0xyz", ".gnu_debugdata" => "\xfd7zXZ\0".b))
    report = inspect_elf("debug_link", path)
    assert_nil report["candidate"]
    assert_equal "../other", report.dig("debuglink", "filename", "text")
    assert_equal %w[build_id alt_build_id], report["lookup_paths"].pluck("kind")
    assert_includes report["limitation_codes"], "name_not_single_segment"
    assert_equal true, report.dig("debugdata", "xz_magic")
    selected = write("selected", candidate)
    result = inspect_elf("debug_link", path, candidate_path: selected)
    assert_equal "matches", result.dig("verification", "status")
    assert_equal "match", result.dig("verification", "build_id", "status")
    assert_equal "match", result.dig("verification", "crc32", "status")
    File.binwrite(selected, program(note("GNU", 3, "efgh")))
    result = inspect_elf("debug_link", path, candidate_path: selected)
    assert_equal "crc32_and_build_id_mismatch", result.dig("verification", "reason")
    assert_raises(Rea::Error) { inspect_elf("debug_link", path, candidate_path: selected, max_candidate_bytes: 12) }
    assert_raises(Rea::Error) { inspect_elf("debug_link", path, max_structure_bytes: 64) }
  end

  test "invalid headers, core dumps and compressed notes are rejected" do
    assert_raises(Rea::Error) { inspect_elf("notes", write("short", "\x7fELF")) }
    core = program("".b)
    core[16, 2] = [4].pack("v")
    assert_raises(Rea::Error) { inspect_elf("notes", write("core", core)) }
    compressed = sections(".note.id" => "abc")
    compressed[52 + 40 + 8, 4] = [0x800].pack("N")
    assert_raises(Rea::Error) { inspect_elf("notes", write("compressed", compressed)) }
  end

  private

  def note(owner, type, bytes, order = "V")
    name = owner + "\0"
    [name.bytesize, bytes.bytesize, type].pack("#{order}3") + name + "\0" * (-name.bytesize % 4) +
      bytes + "\0" * (-bytes.bytesize % 4)
  end

  def program(data)
    id = "\x7fELF\2\1\1".b.ljust(16, "\0")
    header = [2, 62, 1, 0, 64, 0, 0, 64, 56, 1, 64, 0, 0].pack("v2VQ<3Vv6")
    id + header + [4, 0, 120, 0, 0, data.bytesize, data.bytesize, 4].pack("V2Q<6") + data
  end

  def sections(entries)
    names = "\0" + (entries.keys + [".shstrtab"]).join("\0") + "\0"
    count = entries.size + 2
    result = "\x7fELF\1\2\1".b.ljust(16, "\0")
    result << [3, 20, 1, 0, 0, 52, 0, 52, 32, 0, 40, count, count - 1].pack("n2N5n6") << "\0" * (40 * count)
    entries.merge(".shstrtab" => names).each_with_index do |(name, contents), i|
      type = name.start_with?(".note") ? 7 : name == ".shstrtab" ? 3 : 1
      result[52 + (i + 1) * 40, 40] = [names.index(name), type, 0, 0, result.bytesize, contents.bytesize, 0, 0, 4, 0].pack("N*")
      result << contents << "\0" * (-contents.bytesize % 4)
    end
    result
  end
end
