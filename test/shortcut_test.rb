require_relative "test_helper"
require_relative "../lib/rea/shortcut"

class ShortcutTest < ActiveSupport::TestCase
  def inspect_shortcut(bytes, **options)
    args = options.transform_keys(&:to_s).merge("path" => write("document.lnk", bytes))
    record = Rea::Shortcut.call("inspect_windows_shortcut", args)
    assert_equal record, Rea::Evidence.verify!(record)
    record.fetch("normalized_result")
  end

  test "records UTF-16 strings, timestamps, hotkeys and derived file metadata" do
    values = ["Notes", "C:\\Docs\\readme.TXT", "C:\\Docs", "page ☀", "C:\\Icons\\document.ico"]
    bytes = header(0xfc) + values.map { |value| field(value, true) }.join + terminal
    result = inspect_shortcut(bytes)
    assert_equal "complete", result.dig("coverage", "status")
    assert_equal "2024-01-15T12:00:00.000Z", result.dig("header", "creation_time", "iso8601")
    assert_equal %w[shift control], result.dig("header", "hotkey", "modifiers")
    assert_equal "page ☀", result.dig("string_data", "arguments", "value")
    assert_equal ".txt", result.dig("observations", 2, "extension")
    assert_equal true, result.dig("observations", 4, "value")
    assert_raises(Rea::Error) { inspect_shortcut(bytes, max_string_bytes: 12) }
    assert_raises(Rea::Error) { inspect_shortcut(bytes, max_file_bytes: 76) }
  end

  test "records local volume and network names without opening either" do
    volume = [20, 3, 0x123456ab, 16].pack("V*") + "DEV\0"
    data = volume + "C:\\Docs\0" + "book.PDF\0"
    info = [28 + data.bytesize, 28, 1, 28, 48, 0, 56].pack("V*") + data
    result = inspect_shortcut(header(2) + info + terminal)
    assert_equal "123456AB", result.dig("link_info", "volume", "serial")
    assert_equal "DEV", result.dig("link_info", "volume", "label")
    assert_equal ".pdf", result.dig("observations", 2, "extension")
    net = "\\\\example.invalid\\docs\0"
    network = [20 + net.bytesize, 2, 20, 0, 0x20000].pack("V*") + net
    data = network + "notes.txt\0"
    info = [28 + data.bytesize, 28, 2, 0, 0, 28, 28 + network.bytesize].pack("V*") + data
    result = inspect_shortcut(header(2) + info + terminal)
    assert_equal net.delete_suffix("\0"), result.dig("link_info", "common_network_relative_link", "net_name")
    assert_nil result.dig("link_info", "common_network_relative_link", "device_name")
    assert_equal ".txt", result.dig("observations", 2, "extension")
  end

  test "ID list and extra blocks have independent bounds and preserve unknown payload hashes" do
    items = ["/C:\\\0", "\x32".ljust(12, "\0") + "book.txt\0"].map { |s| [s.bytesize + 2].pack("v") + s }.join + "\0\0"
    bytes = header(1) + [items.bytesize].pack("v") + items + [12, 0xa0000004, 1252, 12, 0x99999999].pack("V*") + "data" + terminal
    result = inspect_shortcut(bytes)
    assert_equal %w[volume file_entry], result.dig("id_list", "items").pluck("kind")
    assert_equal "book.txt", result.dig("id_list", "items", 1, "short_name")
    assert_equal 1252, result.dig("extra_data", "blocks", 0, "decoded", "code_page")
    assert_equal Digest::SHA256.hexdigest("data"), result.dig("extra_data", "blocks", 1, "decoded", "sha256")
    assert_raises(Rea::Error) { inspect_shortcut(bytes, max_id_list_items: 1) }
    assert_raises(Rea::Error) { inspect_shortcut(bytes, max_extra_data_blocks: 1) }
  end

  test "reports incomplete declarations without inferring missing values" do
    result = inspect_shortcut(header(0xa0) + [4].pack("v") + "abc")
    assert_equal "partial", result.dig("coverage", "status")
    assert_equal 76, result.dig("coverage", "failing_offset")
    assert_equal "odd_unicode_length", result.dig("issues", 0, "code")
    assert_nil result.dig("observations", 0, "value")
    result = inspect_shortcut(header(0x200) + terminal)
    assert_equal "missing_extra_data_block", result.dig("issues", 0, "code")
    assert_raises(Rea::Error) { inspect_shortcut("not a shell link") }
    assert_raises(Rea::Error) { inspect_shortcut([76].pack("V").ljust(76, "\0")) }
  end

  private

  def header(flags)
    [76].pack("V") + ["0114020000000000c000000000000046"].pack("H*") +
      [flags, 33, 133_497_936_000_000_000, 0, 0, 0, -3, 7, 0x0341, 0, 0, 0].pack("V2Q<3Vl<Vv2V2")
  end

  def terminal = "\0" * 4

  def field(value, wide)
    data = wide ? value.encode("UTF-16LE").b : value.b
    [data.bytesize / (wide ? 2 : 1)].pack("v") + data
  end
end
