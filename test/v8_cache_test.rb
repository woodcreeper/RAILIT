require "test_helper"
require_relative "../lib/rea/v8_cache"

class V8CacheTest < ActiveSupport::TestCase
  # Header digests observed in REA 7.1.0 using the same synthetic byte fixtures.
  HEADERS = {
    24 => "1f769f1095b361616cba29a82c63a9c5e35e85608159d5c35f3dcc1f7b52c93e",
    28 => "585e117e6854fc2f849158361d0cd56c852d9a999f940abdeb16f99c2bfaf58f",
    32 => "9c4174e6afd409d5177b8001d4ab05ac9b934f9e08c6b7233aa4453f081f4ba3"
  }.freeze

  test "accepted layouts preserve header roles, absolute offsets and independent hashes" do
    payload = "\x01Clock\tFace\0done\xff".b
    HEADERS.each do |size, digest|
      bytes = cache(size, payload, 0x20000009)
      record = inspect_bytes(bytes)
      data = Rea::Evidence.verify!(record)["normalized_result"]
      assert_equal digest, Rea::Evidence.digest(data["header"])
      assert_equal Digest::SHA256.hexdigest(bytes), data.dig("artifact", "sha256")
      assert_equal Digest::SHA256.hexdigest(payload), data.dig("payload", "sha256")
      assert_equal [size, bytes.size], record["locations"].last.values_at("start", "end")
      assert_equal [size + 1, size + 12], data["embedded_strings"].pluck("offset")
      assert_equal ["Clock\tFace", "done"], data["embedded_strings"].pluck("text")
      assert_equal payload.size, data.dig("coverage", "scanned_bytes")
      assert_equal size == 24 ? 6 : 5, data["limitations"].size
    end
  end

  test "producer bits are distinct from the recorded source length" do
    { 0 => "unknown", 0x20000000 => "compile_function", 0x40000000 => "module",
      0x80000000 => "module", 0x60000000 => "module" }.each do |flags, producer|
      data = inspect_bytes(cache(32, "", flags | 23))["normalized_result"]
      assert_equal [producer, 23], data["header"].values_at("producer", "source_length")
      assert_empty data["embedded_strings"]
    end
  end

  test "a skipped short run does not consume the count budget and long runs keep a prefix" do
    payload = "test\0done\0" + "x" * 5000
    bytes = cache(32, payload)
    record = inspect_bytes(bytes, "min_string_bytes" => 7, "max_strings" => 1)
    row = record.dig("normalized_result", "embedded_strings").sole
    assert_equal [42, 5000, 4096, true], row.values_at("offset", "bytes", "retained_bytes", "truncated")
    assert_equal "x" * 4096, row["text"]
    assert_raises(Rea::Error) { inspect_bytes(bytes, "max_strings" => 1) }
    assert_raises(Rea::Error) { inspect_bytes(bytes, "max_file_bytes" => bytes.size - 1) }
    assert_raises(Rea::Error) { inspect_bytes(bytes, "max_strings" => 65_537) }
    assert_raises(Rea::Error) { inspect_bytes(bytes, "min_string_bytes" => 3) }
  end

  test "short, foreign, ambiguous and inconsistent headers fail without partial evidence" do
    wide = cache(32, "example payload")
    dual = wide.dup
    dual[16, 4] = [dual.size - 24].pack("V")
    ["x" * 23, "x" * 32, dual, wide.byteslice(0...-1), wide.byteslice(0...-4), cache(28, "\0" * 5)].each do |bytes|
      assert_raises(Rea::Error) { inspect_bytes(bytes) }
    end
  end

  private

  def cache(size, payload, source = 0)
    words = [0xc0de1234, 0x1fab, source, 0x124a]
    words << 0x9911 unless size == 24
    words.push(payload.bytesize, 0)
    words << 0 if size == 32
    words.pack("V*") + payload
  end

  def inspect_bytes(bytes, options = {})
    Rea::V8Cache.call("inspect_v8_code_cache", options.merge("path" => write("module.jsc", bytes)))
  end
end
