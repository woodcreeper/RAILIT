require "test_helper"

class NativeCatalogTest < ActiveSupport::TestCase
  test "supported contracts are all registered and catalog counts agree with the docs" do
    upstream = Rails.root.join("config/rea_tools.txt").read.lines(chomp: true)
    assert_equal upstream.uniq.sort, upstream
    native = Rea::Session::TOOLS.keys
    assert_empty Rea::Session::IMPORTED.keys - native
    assert_empty Rea::Session::IMPORTED.keys - upstream
    assert_equal %w[analyze capabilities inspect_evidence_bundle inventory_artifact], (native - upstream).sort
    assert_includes Rails.root.join("docs/compatibility.md").read,
      "| MCP tools | #{upstream.size} | #{native.size} | #{(upstream & native).size} |"
    Rea::Session::TOOLS.each do |name, (description, fields, required)|
      assert description.present?, name
      assert_empty required - fields.keys.map(&:to_s), name
    end
  end

  test "status distinguishes a registered handler from its current prerequisites" do
    session = Rea::Session.new
    state = -> { session.call("binary_session", {}).dig("result", "tool_availability", "groups") }
    available = ->(name) { state.call.find { |group| group["names"].include?(name) }["available"] }
    assert available.call("inspect_file_strings")
    refute available.call("read_bytes")
    session.call("open_binary", path: write("document", "hello"))
    assert available.call("read_bytes")
    refute available.call("inspect_macho")
    session.call("close_binary", {})
    refute available.call("read_bytes")
  end

  test "nested input paths use the same absolute path requirement as the main MCP input" do
    session = Rea::Session.new(absolute: true)
    path = write("app.wasm", "\0asm\1\0\0\0")
    error = assert_raises(Rea::Error) { session.call("inspect_wasm_artifact", path: path, glue_paths: ["relative.js"]) }
    assert_match(/absolute/, error.message)
    error = assert_raises(Rea::Error) { session.call("inspect_elf_debug_link", path: path, candidate_path: "relative.debug") }
    assert_match(/absolute/, error.message)
    assert_raises(Rea::Error) { session.call("not_registered", {}) }
  end
end
