require_relative "test_helper"
require_relative "../lib/rea/captures"
require "chunky_png"

class CapturesTest < ActiveSupport::TestCase
  test "PNG diff matches the upstream evidence ID and computes region-specific changes" do
    # Pin the compressed bytes used by upstream. Zlib versions may produce different digests.
    before = "iVBORw0KGgoAAAANSUhEUgAAAAUAAAAFCAYAAACNbyblAAAAFElEQVR4nGNiYGD4j46ZGLAACgUB0h0FBgbVnjcAAAAASUVORK5CYII="
    after = "iVBORw0KGgoAAAANSUhEUgAAAAUAAAAFCAYAAACNbyblAAAAIElEQVR4nGNiYGD4j46ZGLAAsGAhNsF+KKcQWRAGYJIAEbYHBqSksB0AAAAASUVORK5CYII="
    args = { "before" => artifact(Base64.strict_decode64(before)), "after" => artifact(Base64.strict_decode64(after)),
      "regions" => [{ "x" => 0, "y" => 0, "width" => 3, "height" => 3 }] }
    record = compare(args)
    assert_equal "ev_dd538d74db327c0dc0f164a39f3a9a000bc1e6ffbf2b24ef5f732db390b0b0c9", record["evidence_id"]
    result = record["normalized_result"]
    assert_equal 2, result["changed_pixels"]
    assert_equal 1, result.dig("region_diffs", 0, "changed_pixels")
    assert_equal 0.08, result["changed_ratio"]
    assert_equal 113, result["maximum_channel_delta"]
    refute_includes JSON.generate(record), "data_base64"
    assert_equal "identical", compare(args.merge("channel_threshold" => 113)).dig("normalized_result", "status")
    assert_equal "dimension_mismatch", compare(args.merge("after" => shot(4, 4))).dig("normalized_result", "status")
    assert_raises(Rea::Error) { compare(args.merge("max_region_pixel_visits" => 8)) }
    assert_raises(Rea::Error) { compare(args.merge("after" => shot(2, 2))) }
  end

  test "PNG input checks digest, dimensions, CRC and expanded size before decoding" do
    before = shot(1, 1)
    bytes = Base64.strict_decode64(before["data_base64"])
    invalid = bytes.dup
    invalid.setbyte(31, invalid.getbyte(31) ^ 1)
    bomb = bytes.byteslice(0, 33) + chunk("IDAT", Zlib.deflate("x" * 100_000)) + chunk("IEND", "")
    huge = bytes.byteslice(0, 8) + chunk("IHDR", [10000, 10000, 8, 6, 0, 0, 0].pack("NNCCCCC")) + bytes.byteslice(33..)
    [before.merge("bytes" => 1), artifact(invalid), artifact(bomb), artifact(huge)].each do |after|
      assert_raises(Rea::Error) { compare("before" => before, "after" => after) }
    end
  end

  test "HAR retains selected ordinals and safe facts without URLs, cookies, bodies or queries" do
    entries = [200, 404].map do |status|
      { "request" => { "method" => "GET", "url" => "https://example.invalid/hidden", "cookies" => ["hidden"] },
        "response" => { "status" => status, "content" => { "text" => "hidden" } }, "time" => 35 }
    end
    path = write("report.har", JSON.generate(log: { version: "1.2", entries: entries }))
    args = { "capture_path" => path, "format" => "har", "record_ordinals" => [1, 0], "sensitive_values" => ["hidden"] }
    record = Rea::Captures.call("inspect_web_network_capture", args)
    assert_equal [404, 200], record.dig("normalized_result", "records").map { |row| row.dig("reported", "response", "status") }
    refute_includes JSON.generate(record), "hidden"
    assert_raises(Rea::Error) { Rea::Captures.call("inspect_web_network_capture", args.merge("record_ordinals" => [2])) }
    assert_raises(Rea::Error) { Rea::Captures.call("inspect_web_network_capture", args.merge("max_input_bytes" => 1)) }
  end

  test "Playwright inventories v10 action boundaries without replay or resource material" do
    lines = [{ type: "context-options", version: 10, browserName: "chromium" },
      { type: "before", callId: "call@1", startTime: 3, method: "click", params: { selector: "hidden" } },
      { type: "after", callId: "call@1", endTime: 4 }, { type: "console", text: "hidden" }]
    stream = lines.map { |line| JSON.generate(line) }.join("\n")
    path = write("trace.zip", zip("trace.trace" => stream, "resources/hidden" => "hidden"))
    record = Rea::Captures.call("inspect_playwright_trace", { "path" => path })
    assert_equal %w[action-before action-after console], record.dig("normalized_result", "events").pluck("kind")
    assert_equal 2, record.dig("normalized_result", "events", 0, "source", "line")
    assert_equal [true, false], record.dig("normalized_result", "members").pluck("decoded")
    refute_includes JSON.generate(record), "hidden"
    assert_raises(Rea::Error) { Rea::Captures.call("inspect_playwright_trace", { "path" => path, "trace_limits" => { "line_bytes" => 2 } }) }
    write("trace.zip", zip("trace.trace" => stream.sub('"version":10', '"version":9')))
    assert_raises(Rea::Error) { Rea::Captures.call("inspect_playwright_trace", { "path" => path }) }
  end

  private

  def compare(args)
    Rea::Captures.call("compare_web_screenshots", args)
  end

  def shot(width, height)
    image = ChunkyPNG::Image.new(width, height, 0x000000ff)
    artifact(image.to_blob(color_mode: ChunkyPNG::COLOR_TRUECOLOR_ALPHA))
  end

  def artifact(bytes)
    { "bytes" => bytes.size, "sha256" => Digest::SHA256.hexdigest(bytes), "media_type" => "image/png", "data_base64" => Base64.strict_encode64(bytes) }
  end

  def chunk(name, bytes)
    [bytes.size].pack("N") + name + bytes + [Zlib.crc32(name + bytes)].pack("N")
  end
end
