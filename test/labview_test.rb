require_relative "test_helper"

class LabviewTest < ActiveSupport::TestCase
  test "reads version digits, Latin-1 names and signed section indexes without returning data" do
    data = rsrc({ "vers" => [[0x11000000].pack("N")], "DFDS" => [compressed("hello"), "raw!"] }, "Ren\xe9".b)
    result = inventory(data)
    assert_equal "11.0", result["labview_version"]
    assert_equal "observed", result["version_coverage"]
    assert_equal %w[unknown unknown], result.values_at("block_diagram", "front_panel")
    assert_equal %w[vers DFDS], result["blocks"].pluck("identifier")
    assert_equal [
      { "index" => 0, "name" => "René", "coding" => "zlib", "stored_bytes" => 17, "decoded_bytes" => 5 },
      { "index" => -1, "name" => "René", "coding" => "none", "stored_bytes" => 4, "decoded_bytes" => nil }
    ], result.dig("blocks", 1, "sections")
    refute_includes result.to_json, "hello"
  end

  test "distinguishes heap declarations, compressed versions and opaque program trees" do
    version = compressed([0x21300000].pack("N"))
    result = inventory(rsrc("vers" => [version], "BDHc" => [""], "FPHb" => [""], "LIBN" => [version], "LVzp" => [version]))
    assert_equal "21.3", result["labview_version"]
    assert_equal %w[present present], result.values_at("block_diagram", "front_panel")
    assert_equal %w[zlib none none none xor], result["blocks"].map { |b| b.dig("sections", 0, "coding") }
    assert result["limitations"].any? { |s| s.include?("LVzp") }
  end

  test "keeps section counts while reporting failed and oversized decoding" do
    oversized = [1 + (64 << 20)].pack("N") + Zlib.deflate("x")
    mismatch = [2].pack("N") + Zlib.deflate("a" * 100_000)
    dictionary = [4, 0x7820].pack("Nn")
    report = inventory(rsrc("vers" => [oversized, mismatch, dictionary, "\xff\0\0\0".b]))
    assert_nil report["labview_version"]
    assert_equal "unknown", report["version_coverage"]
    assert_equal %w[unknown unknown unknown none], report.dig("blocks", 0, "sections").pluck("coding")
    %w[decoded-output FDICT inflate].each { |reason| assert report["limitations"].any? { |s| s.include?(reason) } }
  end

  test "rejects truncated, overlapping, and oversized tables" do
    data = rsrc("DATA" => ["hello"])
    assert_raises(Rea::Error) { inventory(data.chop) }
    assert_raises(Rea::Error) { inventory(rsrc("DATA" => Array.new(4097, ""))) }
    data[24, 4] = [data.unpack1("@16N")].pack("N")
    assert_raises(Rea::Error) { inventory(data) }
  end

  test "only inventories PE RCDATA and uses the largest distinct embedded container" do
    first = rsrc("DATA" => [""])
    second = rsrc("FPHc" => [""], "vers" => [[0x11300000].pack("N")])
    one = inventory(pe(first))
    assert_equal "pe-rcdata-rsrc", one.dig("container", "kind")
    assert_equal 640, one.dig("container", "file_offset")
    assert_equal %w[absent absent absent], one.values_at("version_coverage", "block_diagram", "front_panel")
    both = inventory(pe(first, second))
    assert_equal 2, both.dig("container", "embedded_containers")
    assert_equal "11.3", both["labview_version"]
    assert_equal %w[unknown present], both.values_at("block_diagram", "front_panel")
    other = pe(first)
    other[528, 4] = [11].pack("V")
    assert_raises(Rea::Error) { inventory(other) }
  end

  test "preserves uncertainty for incomplete resource trees and ignores duplicate references" do
    container = rsrc("DATA" => [""])
    wrapper = pe(container, container)
    wrapper[592, 8] = wrapper[576, 8]
    assert_equal 1, inventory(wrapper).dig("container", "embedded_containers")
    wrapper[592, 4] = [0xfffffff0].pack("V")
    result = inventory(wrapper)
    assert_equal "unknown", result["front_panel"]
    assert result["limitations"].any? { |s| s.include?("PE resource tree") }
    wrapper[576, 4] = [0xfffffff0].pack("V")
    assert_raises(Rea::Error) { inventory(wrapper) }
  end

  private

  def inventory(bytes)
    record = Rea::Session.new(absolute: true).call("inspect_labview_artifact", "path" => write("sample.vi", bytes))
    Rea::Evidence.verify!(record).fetch("normalized_result")
  end

  def compressed(content)
    [content.size].pack("N") + Zlib.deflate(content)
  end

  def rsrc(blocks, name = nil)
    data, tables = "".b, "".b
    headers = [blocks.size - 1].pack("N")
    blocks.each do |id, sections|
      headers << id << [sections.size - 1, 4 + 12 * blocks.size + tables.size].pack("N2")
      sections.each_with_index do |section, i|
        tables << [-i, name ? 0 : 0xffffffff, 0, data.size, 0].pack("N5")
        data << [section.size].pack("N") << section << "\0" * (-section.size % 4)
      end
    end
    info = [0, 0, 32, 52, 52 + headers.size + tables.size].pack("N5") + headers + tables
    info << [name.size].pack("C") << name if name
    head = "RSRC\r\n\0\3LVARLBVW".b + [32 + data.size, 32 + info.size, 32, data.size].pack("N4")
    head + data + head + info
  end

  def pe(*containers)
    header = "MZ".b.ljust(512, "\0")
    header[60, 4] = [128].pack("V")
    header[128, 8] = ["PE", 0x8664, 1].pack("a4v2")
    header[148, 6] = [240, 0, 0x20b].pack("v3")
    header[212, 4] = [512].pack("V")
    header[260, 4] = [16].pack("V")
    tree = "\0".b * 128
    tree[14, 10] = [1, 10, 0x80000018].pack("vVV")
    tree[38, 2] = [containers.size].pack("v")
    containers.each_with_index do |container, i|
      tree[40 + i * 8, 8] = [i, 64 + i * 16].pack("VV")
      tree[64 + i * 16, 8] = [0x2000 + tree.size, container.size].pack("VV")
      tree << container
    end
    header[280, 8] = [0x2000, tree.size].pack("VV")
    header[392, 24] = [".rsrc", tree.size, 0x2000, tree.size, 512].pack("a8V4")
    header + tree
  end
end
