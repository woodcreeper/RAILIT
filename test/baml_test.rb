require "test_helper"

class BamlTest < ActiveSupport::TestCase
  def report(data, **options)
    record = Rea::Session.new(absolute: true).call("inspect_baml", path: write("Notes.baml", data), detail: "complete", **options)
    assert_equal Digest::SHA256.hexdigest(data), record.dig("subject", "identity", "sha256")
    Rea::Evidence.verify!(record)["normalized_result"]
  end

  test "declared names and nested bindings retain the outer target property" do
    data = document(
      variable(28, short(1), text("Notes, Version=1.0")), variable(29, short(0), short(1), text("Notes.Window")),
      variable(20, text(""), text("ui"), short(1), short(1)), variable(27, text("ui:Notes"), text("Notes"), short(1)),
      element(0), fixed(45, int(7)), element(-638), variable(25, text("Caption"), short(-1)),
      fixed(7, short(-110)), element(-416), element(-20), fixed(42), variable(16, text("Title")), fixed(43),
      fixed(4), fixed(4), fixed(8), fixed(4), fixed(4)
    )
    result = report(data)
    assert_equal "Notes.Window", result["class_name"]
    assert_equal "0.96", result.dig("format", "reader_version")
    assert_equal ["Notes, Version=1.0"], result.dig("xml_namespaces", 0, "assemblies")
    assert_equal "Notes", result.dig("clr_mappings", 0, "clr_namespace")
    assert_equal 7, result.dig("elements", 0, "connection_id")
    assert_equal "Caption", result.dig("elements", 1, "name")
    assert_equal [nil, 0, 1, 2], result["elements"].pluck("parent")
    assert_equal "TextBlock.Text", result.dig("bindings", 0, "property")
    assert_equal "Title", result.dig("bindings", 0, "path")
    assert_equal "complete", result.dig("coverage", "status")
  end

  test "deferred dictionary values inherit the static keys for their own resource" do
    first = element(-578) + fixed(4)
    keys = variable(38, short(0), int(0), "\1\0") + fixed(39, short(-55), "\0", int(first.size), "\1\0")
    content = keys + fixed(55, "\0", short(0)) + first + element(-620) + fixed(56, short(-24), short(0)) + fixed(4)
    data = document(variable(32, short(0), text("Accent")), element(-524), fixed(37, int(content.size), content), fixed(4))
    result = report(data)
    assert_equal [nil, "Accent", "{x:Type System.Windows.Controls.Button}"], result["elements"].pluck("key")
    assert_equal "StaticResource", result.dig("resource_references", 0, "kind")
    assert_equal "Accent", result.dig("resource_references", 0, "key")
    assert_equal "Control.Background", result.dig("resource_references", 0, "property")
    malformed = data.dup
    malformed[malformed.index(keys) + 4, 4] = int(1)
    assert_raises(Rea::Error) { report(malformed) }
  end

  test "markup references and supported scalar serializers stay data" do
    data = document(variable(32, short(0), text("Accent")), element(-638),
      fixed(35, short(-4), short(189), short(0)), fixed(35, short(-5), short(634), short(-32)),
      variable(6, short(-24), short(744), "\1", [0xff778899].pack("V")),
      variable(6, short(-49), short(195), int(-2)), variable(6, short(-110), short(46), "\1"), fixed(4))
    result = report(data)
    assert_equal "Accent", result.dig("resource_references", 0, "key")
    assert_equal "Control.Foreground", result.dig("bindings", 0, "path")
    assert_equal ["#FF778899", "-2", "True"], result.dig("elements", 0, "properties").last(3).pluck("value")
    assert_equal "complete", result.dig("coverage", "status")
  end

  test "unknown references, open scopes and trailing bytes remain visible" do
    result = report(document(element(75), variable(6, short(7), short(746), "data")) + "extra")
    assert_equal "partial", result.dig("coverage", "status")
    assert_equal "#type75", result.dig("elements", 0, "type")
    assert_equal "#property7", result.dig("elements", 0, "properties", 0, "property")
    assert_nil result.dig("elements", 0, "properties", 0, "value")
    assert_equal 4, result["limitations"].length
  end

  test "truncated, oversized and malformed documents fail without partial output" do
    data = document(element(-254), element(-638), variable(16, text("a" * 256)), fixed(4), fixed(4))
    assert_equal 256, report(data).dig("elements", 1, "content", 0).size
    assert_raises(Rea::Error) { report(data, max_file_bytes: 28) }
    assert_raises(Rea::Error) { report(data, max_records: 4) }
    assert_raises(Rea::Error) { report(data, max_elements: 1) }
    assert_raises(Rea::Error) { report(data, max_text_bytes: 128) }
    assert_raises(Rea::Error) { report(data.chop) }
    assert_raises(Rea::Error) { report(document(fixed(7, short(-49)))) }
    assert_raises(Rea::Error) { report(document(fixed(37, int(90)))) }
    assert_raises(Rea::Error) { report(document(fixed(16, "\xff".b * 5))) }
    assert_raises(Rea::Error) { report(document(variable(16, text("\xff".b)))) }
    assert_raises(Rea::Error) { report(document(variable(16, "\x08a"))) }
    repeated = document(variable(28, short(0), text("N" * 1024)),
      *8.times.map { |i| variable(29, short(i), short(0), text("T#{i}")) })
    assert_raises(Rea::Error) { report(repeated, max_text_bytes: 4096) }
  end

  private

  def short(n) = [n].pack("s<")
  def int(n) = [n].pack("l<")
  def length(n) = n < 128 ? [n].pack("C") : [n | 128].pack("C") + length(n >> 7)
  def text(value) = length(value.bytesize) + value.b
  def fixed(code, *parts) = [code].pack("C") + parts.join
  def element(type) = fixed(3, short(type), "\0")

  def variable(code, *parts)
    bytes = parts.join
    prefix = length(bytes.size + 1).size
    fixed(code, length(bytes.size + prefix), bytes)
  end

  def document(*records)
    header = int(12) + "MSBAML".encode("UTF-16LE").b + [0, 96].pack("v2") * 3
    header + fixed(1, "\0", int(-1), "\0") + records.join + fixed(2)
  end
end
