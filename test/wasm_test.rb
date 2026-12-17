require_relative "test_helper"
require_relative "../lib/rea/wasm"

class WasmTest < ActiveSupport::TestCase
  HEADER = "\0asm\1\0\0\0".b
  # Core module corresponding to REA's tests/fixtures/wasm/{decoded.wat,objdump.txt}.
  MODULE = HEADER + ["010401600000020b0103656e7603666f6f0000030201000503010001071002066d656d6f727902000372756e00010a0601040010000b000c04746573747061796c6f6164"].pack("H*")

  test "WABT fixture section offsets and interface declarations without loading the module" do
    record = inspect_module(MODULE)
    data = record["normalized_result"]
    assert_equal %w[Type Import Function Memory Export Code Custom], data["sections"].pluck("kind")
    assert_equal [10, 16, 29, 33, 38, 56, 64], data["sections"].pluck("start")
    assert_equal [14, 27, 31, 36, 54, 62, 76], data["sections"].pluck("end")
    assert_equal ['(import "env" "foo" (func (;0;) (type 0)))'], data["imports"]
    assert_equal ['(export "memory" (memory 0))', '(export "run" (func 1))'], data["exports"]
    assert_equal "65536", data.dig("interface", "entries", 1, "signature", "page_size")
    assert_equal "not-performed", data["runtime_execution"]
    refute_includes JSON.generate(record), "payload"
    assert_equal record, Rea::Evidence.verify!(record)
  end

  test "glue associations use selected candidates, retain locations, and never follow references" do
    glue = write("loader.js", "const a = './module.wasm'\nconst b = './missing.wasm'")
    facts = inspect_module(MODULE, "glue_paths" => [glue]).dig("normalized_result", "glue").sole
    assert_equal "complete", facts["parse_status"]
    assert_equal ["local-path-candidate", "unresolved"], facts["references"].pluck("association")
    assert_equal [1, 2], facts["references"].pluck("line")
    assert_equal [File.join(@dir, "module.wasm")], facts.dig("references", 0, "candidate_paths")
  end

  test "compare changed signatures, unchanged exports and renamed imports separately" do
    left = inspect_module(MODULE)
    changed = MODULE.sub("foo", "bar").sub("\x05\x03\x01\x00\x01", "\x05\x03\x01\x00\x02")
    right = inspect_module(changed)
    result = compare(left, right)
    assert_equal({ "added" => 1, "removed" => 1, "changed" => 1, "unchanged" => 1, "unknown" => 0 }, result["summary"])
    assert_equal %w[memory run bar foo], result["changes"].pluck("name")
    assert_equal "complete-within-inputs", result["coverage"]
    assert_equal 2, compare(left, right, "exports")["changes"].size
    assert_raises(Rea::Error) { compare(left, right, "both", 64) }
    right["normalized_result"]["interface"]["entries"].first["name"] = "altered"
    assert_raises(Rea::Error) { compare(left, right) }
  end

  test "missing historical interface and duplicate names never prove equivalence" do
    left = inspect_module(MODULE)
    older = inspect_module(MODULE)
    older["normalized_result"].delete("interface")
    older["evidence_id"] = Rea::Evidence.id(older)
    assert_equal "unknown", compare(older, left)["coverage"]
    duplicate = inspect_module(MODULE)
    entries = duplicate.dig("normalized_result", "interface", "entries")
    entries << entries.first
    duplicate["evidence_id"] = Rea::Evidence.id(duplicate)
    assert_equal 1, compare(left, duplicate)["summary"]["unknown"]
    assert_equal "partial", compare(left, duplicate)["coverage"]
  end

  test "refuses malformed lengths, bad indices and exceeded byte limits" do
    ["ordinary text", MODULE.byteslice(0...-1), HEADER + "\x01\x80\x80\x80\x80\x80".b,
     HEADER + "\x07\x05\x01\x01f\0\x03".b, HEADER + "\1\1\0\1\1\0"].each do |data|
      assert_raises(Rea::Error) { inspect_module(data) }
    end
    assert_raises(Rea::Error) { inspect_module(MODULE, "max_input_bytes" => 8) }
    assert_raises(Rea::Error) { inspect_module(MODULE, "max_interface_bytes" => 32) }
  end

  private

  def inspect_module(bytes, options = {})
    Rea::Wasm.call("inspect_wasm_artifact", options.merge("path" => write("module.wasm", bytes)))
  end

  def compare(left, right, scope = "both", budget = 1 << 20)
    Rea::Wasm.call("compare_wasm_interfaces", { "left" => left, "right" => right,
      "scope" => scope, "max_interface_bytes" => budget })["normalized_result"]
  end
end
