require_relative "test_helper"
require_relative "../lib/rea/kernel_module"

class KernelModuleTest < ActiveSupport::TestCase
  def inspect_module(bytes, **limits)
    path = write("sample.ko", bytes)
    record = Rea::KernelModule.call("inspect_kernel_module", limits.transform_keys(&:to_s).merge("path" => path))
    assert_equal record, Rea::Evidence.verify!(record)
    record.fetch("normalized_result")
  end

  test "preserves repeated module fields and decodes both version formats" do
    bytes = image(".modinfo" => "name=demo\0alias=one\0alias=two\0depends=\0",
      "__versions" => [0x1234567890].pack("Q<") + "example".ljust(56, "\0"),
      "__version_ext_names" => "alpha\0beta\0", "__version_ext_crcs" => [17, 18].pack("V*"),
      ".gnu.linkonce.this_module" => "declaration", ".init.text" => "\0\0", "__ksymtab_strings" => "sample\0")
    report = inspect_module(bytes)
    assert_equal "complete", report.dig("coverage", "status")
    assert_equal %w[name alias alias depends], report.dig("modinfo", "entries").pluck("key")
    assert_equal "", report.dig("modinfo", "entries", 3, "value")
    assert_equal "0000001234567890", report.dig("versions", "entries", 0, "crc_hex")
    assert_equal "00000012", report.dig("extended_versions", "entries", 1, "crc_hex")
    assert_equal "beta", report.dig("extended_versions", "entries", 1, "name")
    assert_equal "present", report.dig("this_module", "status")
    assert_equal 2, report.dig("init_text", "bytes")
    assert_equal "sample", report.dig("ksymtab", "strings", "entries", 0, "value")
    assert_raises(Rea::Error) { inspect_module(bytes, max_entries: 2) }
    assert_raises(Rea::Error) { inspect_module(bytes, max_file_bytes: 64) }
    assert_raises(Rea::Error) { inspect_module(bytes, max_structure_bytes: 64) }
  end

  test "bounds text without changing observed source hashes and flags malformed entries" do
    bytes = image(".modinfo" => "description=example\0invalid\0name=demo")
    report = inspect_module(bytes, max_modinfo_key_bytes: 4, max_modinfo_value_bytes: 4)
    assert_equal "partial", report.dig("coverage", "status")
    entries = report.dig("modinfo", "entries")
    assert_equal %w[key value], entries.first["omitted_fields"]
    assert_equal "observed", entries.first["status"]
    assert_equal Digest::SHA256.hexdigest("description=example\0"), entries.first["raw_sha256"]
    assert_equal "modinfo_missing_separator", entries[1]["reason"]
    assert_equal "unterminated_modinfo_entry", entries[2]["reason"]
    assert_equal "demo", entries[2]["value"]
  end

  test "does not pair mismatched version arrays or interpret an unproven CRC table layout" do
    bytes = image("__version_ext_names" => "one\0", "__version_ext_crcs" => [1, 2].pack("V*"),
      "__kcrctab" => [1, 2, 3].pack("V*"))
    report = inspect_module(bytes)
    assert_equal "version_ext_count_mismatch", report.dig("extended_versions", "reason")
    assert_empty report.dig("extended_versions", "entries")
    assert_equal "unsupported", report.dig("ksymtab", "kcrctab", "status")
    assert_equal "partial", report.dig("coverage", "status")
  end

  test "hashes stored signature bytes and rejects unsupported image types" do
    bytes = image(".modinfo" => "name=sample\0")
    trailer = "example" + [0, 0, 2, 0, 0, 0, 0, 0, 7].pack("C8N") + "~Module signature appended~\n"
    report = inspect_module(bytes + trailer)
    assert_equal "present", report.dig("signature", "status")
    assert_equal Digest::SHA256.hexdigest("example"), report.dig("signature", "pkcs7", "sha256")
    bytes[16, 2] = [3].pack("v")
    assert_raises(Rea::Error) { inspect_module(bytes) }
    assert_raises(Rea::Error) { inspect_module("not an ELF module") }
  end

  private

  def image(entries)
    names = "\0" + (entries.keys + [".shstrtab"]).join("\0") + "\0"
    count = entries.size + 2
    bytes = "\x7fELF\2\1\1".b.ljust(16, "\0")
    bytes << [1, 62, 1, 0, 0, 64, 0, 64, 56, 0, 64, count, count - 1].pack("v2VQ<3Vv6") << "\0" * (64 * count)
    entries.merge(".shstrtab" => names).each_with_index do |(label, data), i|
      type = label == ".shstrtab" ? 3 : 1
      bytes[64 * (i + 2), 64] = [names.index(label), type, 0, 0, bytes.bytesize, data.bytesize, 0, 0, 1, 0].pack("V2Q<4V2Q<2")
      bytes << data << "\0" * (-data.bytesize % 4)
    end
    bytes
  end
end
