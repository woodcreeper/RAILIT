require_relative "test_helper"
require_relative "../lib/rea/darwin"

class DarwinTest < ActiveSupport::TestCase
  def thin(cpu = 0x100000c, subtype = 0)
    build = [50, 24, 1, 14 << 16, 15 << 16, 0].pack("V*")
    uuid = [27, 24].pack("V2") + (0...16).to_a.pack("C*")
    [0xfeedfacf, cpu, subtype, 1, 2, build.size + uuid.size, 0x2000, 0].pack("V*") + build + uuid
  end

  def fat
    intel = thin(0x1000007, 3)
    arm = thin
    [0xcafebabe, 2, 0x1000007, 3, 48, intel.size, 3,
     0x100000c, 0, 48 + intel.size, arm.size, 3].pack("N*") + intel + arm
  end

  def report(name, bytes, **args)
    path = write("notes.o", bytes)
    record = Rea::Darwin.call(name, args.transform_keys(&:to_s).merge("path" => path))
    Rea::Evidence.verify!(record)["normalized_result"]
  end

  test "thin and universal Mach-O metadata uses slice-relative locations without developer tools" do
    architectures = report("list_architectures", fat).fetch("architectures")
    assert_equal %w[x86_64 arm64], architectures["items"].pluck("name")
    assert_equal [48, 48 + thin.size], architectures["items"].pluck("file_offset")
    assert_equal [8, 8], architectures["items"].pluck("alignment")
    result = report("inspect_macho", thin)
    assert_equal "00010203-0405-0607-0809-0A0B0C0D0E0F", result["uuid"]
    assert_equal "arm64", result.dig("selected_architecture", "name")
    assert_equal "14.0", result.dig("build_metadata", "items", 0, "minimum_os")
    assert_equal %w[LC_BUILD_VERSION LC_UUID], result.dig("load_commands", "items").pluck("kind")
    assert_empty result["provenance"]
    refute result.dig("imports", "exhaustive")
  end

  test "rejects changed targets, truncated commands, out-of-range slices and corrupt names" do
    corrupt = thin
    corrupt[36, 4] = [0xffffffff].pack("V")
    assert_raises(Rea::Error) { report("inspect_macho", corrupt) }
    assert_raises(Rea::Error) { report("list_architectures", fat.chop) }
    assert_raises(Rea::Error) { report("inspect_macho", thin, expected_sha256: "f" * 64) }
    assert_raises(Rea::Error) { report("inspect_signature", "text") }
    assert_raises(Rea::Error) { report("demangle_swift", thin, symbols: ["line\nbreak"]) }
  end

  test "display-only signature inspection preserves unsigned and entitlement evidence" do
    reader = Class.new do
      attr_reader :provenance
      def initialize
        @provenance = []
      end

      def run(tool, *args)
        raise unless tool == "codesign" && args.first == "-d"
        case args[1]
        when "--verbose=4" then ["", "Identifier=org.notes\nFormat=Mach-O thin (arm64)\nCodeDirectory flags=0x10000(runtime)\n"]
        when "-r-" then ["designated => identifier org.notes\n", ""]
        when "--entitlements" then ["<plist><dict><key>com.apple.developer.carplay-audio</key><true/></dict></plist>".b, ""]
        end
      end
    end.new
    result = Rea::Darwin::Signature.new(reader, Rea::Darwin::Image.new(thin)).read
    assert_equal "org.notes", result["identifier"]
    assert_equal "identifier org.notes", result["designated_requirement"]
    assert result["hardened_runtime"]
    assert_equal ["audio"], result.dig("carplay", "categories")
  end

  test "Swift names remain ordered and mixed spellings do not discard valid rows" do
    reader = Object.new
    def reader.provenance = []
    def reader.run(tool, *args)
      raise unless tool == "swift-demangle" && args.take(2) == ["--compact", "--"]
      ["main.foo() -> ()\nplain\n$sBad\n", ""]
    end
    rows = Rea::Darwin.demangle(reader, ["$s4main3fooyyF", "plain", "$sBad", "_"])["symbols"]
    assert_equal %w[demangled unchanged invalid invalid], rows.pluck("status")
    assert_equal "main.foo() -> ()", rows.first["output"]
  end

  test "LC_FUNCTION_STARTS pages maintain data ownership outside the selected page" do
    path = write("metadata.o", table_image)
    result = Rea::Session.new(absolute: true).call("inspect_macho_function_starts", path: path, limit: 1)
    report = Rea::Evidence.verify!(result)["normalized_result"]
    assert_equal 2, report.dig("coverage", "total_starts")
    assert_equal 1, report.dig("page", "next_starts_offset")
    assert_equal "0x1180", report.dig("starts", 0, "vmaddr")
    assert_equal "DICE_KIND_DATA", report.dig("data_in_code_entries", 0, "kind")
    data = report("inspect_macho_function_starts", table_image, kind: "data")
    assert_empty data["starts"]
    assert_equal "0x1180", data.dig("data_in_code_entries", 0, "owner", "vmaddr")
    assert_raises(Rea::Error) { report("inspect_macho_function_starts", table_image, max_entries: 2) }
    assert_raises(Rea::Error) { report("inspect_macho_function_starts", fat) }
    selected = report("inspect_macho_function_starts", fat, architecture: "arm64")
    assert_equal 48 + thin.size, selected.dig("selected_slice", "offset")
    assert_equal "absent", selected.dig("function_starts", "status")
  end

  test "unterminated metadata produces partial coverage" do
    bytes = table_image
    bytes[512, 8] = "\x81".b * 8
    report = report("inspect_macho_function_starts", bytes)
    assert_equal "partial", report.dig("coverage", "status")
    assert_equal 1, report.dig("coverage", "uleb_truncated")
    assert_empty report["starts"]
  end

  private

  def table_image
    header = [0xfeedfacf, 0x100000c, 0, 2, 4, 256, 0, 0].pack("V*")
    text = [25, 152, "__TEXT", 4096, 512, 0, 512, 5, 5, 1, 0].pack("V2a16Q<4V4")
    section = ["__text", "__TEXT", 4480, 128, 384, 0, 0, 0, 0x80000400, 0, 0, 0].pack("a16a16Q<2V8")
    linkedit = [25, 72, "__LINKEDIT", 4608, 16, 512, 16, 1, 1, 0, 0].pack("V2a16Q<4V4")
    commands = [38, 16, 512, 8, 41, 16, 520, 8].pack("V8")
    tables = [128, 3, 16, 0, 0, 0, 0, 0, 388, 2, 1].pack("C8Vvv")
    (header + text + section + linkedit + commands).ljust(512, "\0") + tables
  end
end
