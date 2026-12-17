require "test_helper"

class PeElectronTest < ActiveSupport::TestCase
  def pe
    file = "MZ".b.ljust(1024, "\0")
    file[60, 4] = [64].pack("V")
    file[64, 8] = "PE\0\0".b + [0x8664, 1].pack("v2")
    file[84, 2] = [240].pack("v")
    file[88, 2] = [0x20b].pack("v")
    file[112, 8] = [8192].pack("Q<")
    file[120, 8] = [4096, 512].pack("V2")
    file[144, 8] = [8192, 512].pack("V2")
    file[196, 4] = [16].pack("V")
    file[328, 5] = ".data"
    file[336, 16] = [512, 4096, 512, 512].pack("V*")
    file[364, 4] = [0x40000040].pack("V")
    file
  end

  def inspect_bytes(name, bytes, **args)
    path = write("test.exe", bytes)
    evidence = Rea::Session.new(absolute: true).call(name, args.merge(path: path))
    assert_equal Digest::SHA256.hexdigest(bytes), evidence.dig("subject", "identity", "sha256")
    Rea::Evidence.verify!(evidence)["normalized_result"]
  end

  test "overlay entropy, unmapped bytes and certificate ranges stay separate" do
    result = inspect_bytes("inspect_pe_overlay", pe + "HELLO WORLD")
    assert_equal 1024, result["image_end"]
    assert_equal 2.8454, result.dig("ranges", 0, "entropy", "shannon_bits")
    assert_nil inspect_bytes("inspect_pe_certificates", pe)["table"]
    refute inspect_bytes("inspect_pe_overlay", pe)["present"]
    file = pe
    file[232, 8] = [1032, 16].pack("V2")
    file << "ABCDEFGH" << [12, 512, 1].pack("Vvv") << "abcd\0\0\0\0" << "tail"
    rows = inspect_bytes("inspect_pe_overlay", file)["ranges"]
    assert_equal %w[other certificate_table other], rows.pluck("role")
    assert_equal [8, 16, 4], rows.pluck("size")
    row = inspect_bytes("inspect_pe_certificates", file)["entries"].first
    assert_equal "x509", row["certificate_type_name"]
    assert_equal Digest::SHA256.hexdigest("abcd"), row.dig("payload", "sha256")
    assert_equal 1040, row.dig("payload", "location", "offset")
  end

  test "truncated sections, oversized directories, budgets and bad certificates fail closed" do
    file = pe
    assert_raises(Rea::Error) { inspect_bytes("inspect_pe_overlay", file, max_file_bytes: 256) }
    assert_raises(Rea::Error) { inspect_bytes("inspect_pe_overlay", file.chop) }
    file[232, 8] = [1024, 16].pack("V2")
    assert_raises(Rea::Error) { inspect_bytes("inspect_pe_certificates", file) }
    file << [12, 512, 2].pack("Vvv") << "abcd\0\0\0\0"
    assert_raises(Rea::Error) { inspect_bytes("inspect_pe_certificates", file) }
    file[1024, 16] = [8, 512, 1].pack("Vvv") * 2
    assert_raises(Rea::Error) { inspect_bytes("inspect_pe_certificates", file, max_entries: 1) }
    assert_equal 2, inspect_bytes("inspect_pe_certificates", file)["entries"].size
  end

  test "Electron fuse reader preserves markers split across read windows and truncated wires" do
    file = pe.ljust(Rea::Electron::WINDOW - 7, "\0") << Rea::Electron::MARK << "\x01\x0801010101"
    file << Rea::Electron::MARK << "\x02\x03r"
    result = inspect_bytes("inspect_electron_fuses", file)
    first, second = result.dig("slices", 0, "sentinels")
    assert first["complete"]
    assert_equal "enabled", first.dig("fuses", 1, "state")
    assert_equal 4, result["runtime_implications"].size
    refute second["complete"]
    assert_nil second.dig("fuses", 0, "name")
    assert_equal "removed", second.dig("fuses", 0, "state")
    assert_empty inspect_bytes("inspect_electron_fuses", pe)["runtime_implications"]
  end

  test "Electron bundles cannot redirect the reader outside their framework" do
    root = File.join(@dir, "Demo.app")
    framework = File.join(root, "Contents", "Frameworks", Rea::Electron::FRAMEWORK)
    FileUtils.mkdir_p(framework)
    File.symlink(write("sample", pe), File.join(framework, "Electron Framework"))
    assert_raises(Rea::Error) { Rea::Session.new.call("inspect_electron_fuses", path: root) }
  end
end
