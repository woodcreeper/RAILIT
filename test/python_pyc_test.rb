require "test_helper"

class PythonPycTest < ActiveSupport::TestCase
  def read_pyc(bytes, **options)
    record = Rea::Session.new(absolute: true).call("inspect_python_pyc", path: write("notes.pyc", bytes), detail: "complete", **options)
    assert_equal Digest::SHA256.hexdigest(bytes), record.dig("subject", "identity", "sha256")
    assert_equal [0, 16], record["locations"].drop(1).pluck("start")
    Rea::Evidence.verify!(record)["normalized_result"]
  end

  test "pinned headers select the right code layouts and expose only bytecode length and digest" do
    [[3392, "3.7", 37], [3401, "3.8", 37], [3413, "3.8", 38], [3425, "3.9", 38], [3439, "3.10", 38],
      [3495, "3.11", 311], [3531, "3.12", 311], [3571, "3.13", 311], [3627, "3.14", 311], [3666, "3.15", 311]].each do |magic, version, layout|
      result = read_pyc(header(magic) + code(layout, local: true))
      assert_equal [version, "py#{layout}", 1234, 34], result["header"].values_at("python_version", "code_layout", "source_mtime", "source_size")
      root = result["code_objects"].first
      assert_equal({ "bytes" => 2, "sha256" => Digest::SHA256.hexdigest("\0\0") }, root["bytecode"])
      assert_equal ["x"], root[layout == 311 ? "localsplusnames" : "varnames"]
      assert_equal "complete", result.dig("coverage", "status")
    end
  end

  test "hash headers and shared code constants retain one nested index and scalar-safe previews" do
    child = code(name: "caption", local: true, flagged: true)
    content = header(3531, 3) + code(flagged: true, consts: [child, ref(1), utf8("💡" * 41), text("x" * 81)])
    value = read_pyc(content)
    assert_equal content.byteslice(8, 8).unpack1("H*"), value.dig("header", "source_hash_hex")
    assert_nil value.dig("header", "source_size")
    assert_equal ["<module>", "caption"], value["code_objects"].pluck("name")
    root = value["code_objects"].first
    assert_equal [1], root["nested_code"]
    assert_equal "💡" * 40, root.dig("consts", 2, "value")
    assert root.dig("consts", 2, "truncated")
    assert_equal "x" * 80, root.dig("consts", 3, "value")
    assert_equal 4, value.dig("coverage", "marshal_depth")
  end

  test "recursive containers retain their lengths and nested code links without recursive output" do
    recursive = "\xdb".b + int(2) + ref(0) + code(name: "child")
    set = ">" + int(3) + "i" + int(1) + "TN"
    dict = "{" + text("key") + "N" + text("key") + "T0"
    result = read_pyc(header(3627) + code(consts: [recursive, ref(0), set, dict, ":NNN"]))
    root = result["code_objects"].first
    assert_equal [1], root["nested_code"]
    assert_equal [2, 2, 2, 1, nil], root["consts"].pluck("length")
    assert_equal %w[list list frozenset dict slice], root["consts"].pluck("kind")
    assert_equal "child", result.dig("code_objects", 1, "name")
  end

  test "numeric values preserve signs, bounded integer previews and nonfinite floats" do
    large = "l" + int(20) + [1].pack("v") * 20
    floats = ["g" + [-0.0].pack("E"), "y" + [Float::NAN, Float::INFINITY].pack("E2"), "f\x04-inf"]
    result = read_pyc(header(3571, 6) + code(consts: [large, "I" + [-(2**63)].pack("q<"), *floats]))
    rows = result.dig("code_objects", 0, "consts")
    assert_nil rows[0]["value"]
    assert_equal 286, rows[0]["bits"]
    assert_equal (-(2**63)).to_s, rows[1]["value"]
    assert_equal "-0.0", rows[2]["value"]
    assert_equal ["nan", "inf"], rows[3].values_at("real", "imag")
    assert_equal "-inf", rows[4]["value"]
    assert_equal 6, result["limitations"].length
  end

  test "shared references cannot amplify the report or container keys beyond the requested budgets" do
    name = "\xfa".b + [90].pack("C") + "a" * 90
    repeated = header(3495) + code(names: [name] + [ref(0)] * 12)
    assert_raises(Rea::Error) { read_pyc(repeated, max_file_bytes: repeated.size) }
    entries = ["\xa9\x01N".b]
    12.times { |i| entries << "\xa9\x02".b + ref(i) * 2 }
    entries << ">" + int(1) + ref(12)
    assert_raises(Rea::Error) { read_pyc(header(3495) + code(consts: entries), max_string_bytes: 256) }
  end

  test "unsupported layouts, malformed fields and exhausted budgets fail without partial reports" do
    data = header(3495) + code
    assert_raises(Rea::Error) { read_pyc(data, max_objects: 4) }
    assert_raises(Rea::Error) { read_pyc(data, max_depth: 1) }
    assert_raises(Rea::Error) { read_pyc(data, max_file_bytes: 16) }
    assert_raises(Rea::Error) { read_pyc(data, max_string_bytes: 4) }
    assert_raises(Rea::Error) { read_pyc(header(3391) + code(37)) }
    assert_raises(Rea::Error) { read_pyc(header(3667) + code) }
    assert_raises(Rea::Error) { read_pyc(header(3495) + code(consts: [":NNN"])) }
    assert_raises(Rea::Error) { read_pyc(header(3495) + code(consts: [ref(0)])) }
    assert_raises(Rea::Error) { read_pyc(header(3495) + code(consts: ["(" + int(2**31 - 1)])) }
    assert_raises(Rea::Error) { read_pyc(header(3495) + code(consts: ["0"])) }
    assert_raises(Rea::Error) { read_pyc(header(3495) + code(consts: [utf8("\xff".b)])) }
    assert_raises(Rea::Error) { read_pyc(data.chop) }
    assert_raises(Rea::Error) { read_pyc(data + "N") }
    assert_raises(Rea::Error) { read_pyc(header(3495) + "N") }
    assert_raises(Rea::Error) { read_pyc(header(3495) + code(names: ["N"])) }
  end

  private

  def int(n) = [n].pack("l<")
  def ref(n) = "r" + int(n)
  def blob(v) = "s".b + int(v.bytesize) + v.b
  def text(v) = "z".b + [v.bytesize].pack("C") + v.b
  def utf8(v) = "u".b + int(v.bytesize) + v.b
  def tuple(*entries) = ")".b + [entries.size].pack("C") + entries.join
  def header(magic, flags = 0) = [magic, 0x0a0d, flags, 1234, 34].pack("vvV3")

  def code(layout = 311, name: "<module>", consts: ["N"], names: [], local: false, flagged: false)
    fields = flagged ? "\xe3".b : "c".b
    fields << int(local ? 1 : 0)
    fields << int(0) unless layout == 37
    fields << int(0)
    fields << int(local ? 1 : 0) if layout != 311
    fields << int(1) << int(0) << blob("\0\0") << tuple(*consts) << tuple(*names)
    fields << (local ? tuple(text("x")) : tuple)
    fields << (layout == 311 ? blob(local ? " " : "") : tuple + tuple)
    fields << text("notes.py") << text(name)
    fields << text(name) if layout == 311
    fields << int(1) << blob("")
    fields << blob("") if layout == 311
    fields
  end
end
