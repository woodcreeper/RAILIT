require_relative "test_helper"
require_relative "../lib/rea/devicetree"

class DevicetreeTest < ActiveSupport::TestCase
  def inspect_tree(bytes, **options)
    args = options.transform_keys(&:to_s).merge("path" => write("board.dtb", bytes))
    record = Rea::Devicetree.call("inspect_devicetree", args)
    assert_equal record, Rea::Evidence.verify!(record)
    record.fetch("normalized_result")
  end

  test "device summary, memory reservations, register cells and references are derived locally" do
    board = tree({ "compatible" => "example,board\0generic\0", "model" => "Demo\0",
      "aliases" => { "screen" => "/lcd\0" }, "chosen" => { "stdout-path" => "screen\0" },
      "lcd" => { "reg" => [1, 0, 32], "phandle" => [7] }, "ui" => { "remote-endpoint" => [7], "msi-parent" => [9] } })
    result = inspect_tree(board)
    assert_equal "Demo", result.dig("summary", "model")
    assert_equal ["example,board", "generic"], result.dig("summary", "compatible")
    assert_equal "screen", result.dig("summary", "stdout_path")
    assert_equal "/lcd", result.dig("summary", "aliases", 0, "path")
    assert_equal "0x1000", result.dig("reservations", 0, "size")
    assert_equal "0x100000000", result.dig("nodes", 3, "properties", 0, "derived", "reg", 0, "address")
    assert_equal ["/lcd", nil], result["references"].pluck("target")
    assert_equal "complete", result.dig("coverage", "status")
    assert_raises(Rea::Error) { inspect_tree(board, max_decoded_bytes: 1024) }
    assert_raises(Rea::Error) { inspect_tree(board, max_depth: 1) }
    assert_raises(Rea::Error) { inspect_tree(board, max_properties: 2) }
    assert_raises(Rea::Error) { inspect_tree(board, max_nodes: 2) }
    assert_raises(Rea::Error) { inspect_tree(board, max_file_bytes: 64) }
  end

  test "ambiguous handles remain unresolved, and conflicts, undecodable registers and trailing data are reported" do
    board = tree({ "a" => { "phandle" => [1], "linux,phandle" => [2], "reg" => [3] },
      "b" => { "interrupt-parent" => [1], "extra" => "a" * 300 } }, 16)
    result = inspect_tree(board + "tail")
    assert_nil result.dig("header", "size_dt_struct")
    assert_nil result.dig("references", 0, "target")
    assert_equal "partial", result.dig("coverage", "status")
    assert_equal 4, result.dig("coverage", "trailing_bytes")
    assert_equal true, result.dig("nodes", 2, "properties", 1, "truncated")
    assert_equal 512, result.dig("nodes", 2, "properties", 1, "hex").size
    assert_match(/conflicts/, result["limitations"].join)
  end

  test "rejects unsupported versions, out-of-range offsets, overlapping blocks and properties after children" do
    assert_raises(Rea::Error) { inspect_tree(tree({}, 15)) }
    assert_raises(Rea::Error) { inspect_tree(tree({}).chop) }
    assert_raises(Rea::Error) { inspect_tree(tree({ "a" => {}, "late" => [1] })) }
    malformed = tree({ "a" => [123] })
    malformed[12, 4] = [72].pack("N")
    assert_raises(Rea::Error) { inspect_tree(malformed) }
    assert_equal "complete", inspect_tree(tree({}, 18)).dig("coverage", "status")
  end

  private

  def tree(root, version = 17)
    structure, labels = "".b, "".b
    append = ->(data) { structure << data << "\0" * (-data.bytesize % 4) }
    visit = lambda do |name, props|
      structure << [1].pack("N")
      append.call(name + "\0")
      props.each do |key, value|
        if value.is_a?(Hash)
          visit.call(key, value)
        else
          data = value.is_a?(Array) ? value.pack("N*") : value
          structure << [3, data.bytesize, labels.bytesize].pack("N*")
          labels << key << "\0"
          append.call(data)
        end
      end
      structure << [2].pack("N")
    end
    visit.call("", root)
    structure << [9].pack("N")
    [0xd00dfeed, 72 + structure.bytesize + labels.bytesize, 72, 72 + structure.bytesize, 40, version, 16, 0,
      labels.bytesize, structure.bytesize].pack("N*") + [0x80000000, 0x1000, 0, 0].pack("Q>*") + structure + labels
  end
end
