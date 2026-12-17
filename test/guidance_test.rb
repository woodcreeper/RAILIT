require_relative "test_helper"
require_relative "../lib/rea/guidance"

class GuidanceTest < ActiveSupport::TestCase
  # Digests of the structuredContent objects returned by REA 7.1.0 over MCP.
  ENTROPY = %w[
    e5ea58e0eef3676d752e79736e8ce9153d499fb452181741dd67b1408a9adcaf
    110f18c12e925bf153ec056d40a61ed7aeb4d2b31dd026737bd7fc074dc1ac64
    dbae9c513a56ecf48bdbfdc63cceee80f56e8918f093006708c65e39bb3e6b1f
  ].freeze

  test "search, paginate and read whole sections using upstream-compatible locators" do
    cursor = nil
    ENTROPY.each_with_index do |digest, index|
      page = search("byte entropy", { "cursor" => cursor, "limit" => 1 }.compact)
      assert_equal index, page["offset"]
      assert_equal digest, Rea::Evidence.digest(page)
      match = page["matches"].sole
      section = read(match["locator"])
      assert_equal "section", section["status"]
      assert_equal match["heading"], section["heading"]
      assert_equal match["content_length"], section["content"].encode("UTF-16LE").bytesize / 2
      cursor = page["next_cursor"]
    end
    assert_nil cursor
  end

  test "a query spanning multiple subsections selects their common parent and pointers" do
    page = search("DOS SQLite", "limit" => 1)
    assert_equal "bcaec4152e0629ad6b6fdd1c79eb91599465bbbd81aa2d7c3591955946ab8b53", Rea::Evidence.digest(page)
    match = page["matches"].sole
    assert_equal "subsections", match["match_scope"]
    assert_equal %w[dos sqlite], match["subsections"].pluck("matched_terms").flatten.sort
    assert_equal "no_matches", search("the what is at")["status"]
    assert_equal "no_matches", search("xyzwqff")["status"]
  end

  test "malformed, mismatched and stale tokens cannot select arbitrary paths" do
    page = search("SQLite", "limit" => 1)
    bad = page["next_cursor"]
    assert_raises(Rea::Error) { search("another", "cursor" => bad) }
    assert_raises(Rea::Error) { search("SQLite", "limit" => 21) }
    assert_raises(Rea::Error) { search(" ") }
    assert_raises(Rea::Error) { read("../../file") }
    assert_equal "stale_continuation", search("SQLite", "cursor" => change(bad, "bundle" => "0" * 64))["status"]
    locator = page["matches"].sole["locator"]
    assert_equal "stale_locator", read(change(locator, "section" => "0" * 64))["status"]
    assert_raises(Rea::Error) { read(change(locator, "guide" => "../secret")) }
  end

  test "guided workflows share the six prompt contracts and require named nonblank arguments" do
    list = Rea::Guidance.call("guided_workflows", { "action" => "list" })
    assert_equal "2e8d6d34bc3b9d8db35f8b03052e00e6348483b1ea961d9af2c0b0b916affa71", Rea::Evidence.digest(list)
    list["workflows"].each do |entry|
      request = { "action" => "render", "workflow_id" => entry["workflow_id"] }
      assert_raises(Rea::Error) { Rea::Guidance.call("guided_workflows", request) }
      request["arguments"] = entry["arguments"].to_h { |field| [field["name"], "example"] }
      text = Rea::Guidance.call("guided_workflows", request)["rendered_prompt"]
      assert_includes text, JSON.generate(request["arguments"].sort.to_h)
      request["arguments"].transform_values! { " " }
      assert_raises(Rea::Error) { Rea::Guidance.call("guided_workflows", request) }
    end
  end

  private

  def search(query, options = {})
    Rea::Guidance.call("search_guidance", options.merge("query" => query))
  end

  def read(locator)
    Rea::Guidance.call("read_guidance_section", { "locator" => locator })
  end

  def change(token, fields)
    prefix, payload = token.split(".")
    data = JSON.parse(Base64.urlsafe_decode64(payload))
    prefix + "." + Base64.urlsafe_encode64(JSON.generate(data.merge(fields)), padding: false)
  end
end
