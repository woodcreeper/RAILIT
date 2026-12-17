require_relative "test_helper"
require_relative "../lib/rea/cli"

class OutputTest < ActiveSupport::TestCase
  FILTER = "normalized_result.window,normalized_result.blocks,normalized_result.thresholds"

  setup do
    @path = write("sample.bin", "abcdefghijklmnopqrst")
    @evidence = Rea::Entropy.inspect_file(@path)
  end

  test "REA entropy fixture renders deterministically as JSON, TOON, YAML and Markdown" do
    json = render(filter: FILTER)
    assert_equal '{"normalized_result":{"blocks":[{"offset":0,"length":20,"entropy":4.3219}],"thresholds":{"high":7.2,"low":1},"window":{"offset":0,"length":20}}}', json
    assert_equal JSON.parse(json), YAML.safe_load(render(filter: FILTER, format: "yaml"))
    assert_equal <<~TOON.chomp, render(filter: FILTER, format: "toon")
      normalized_result:
        blocks[1]{offset,length,entropy}:
          0,20,4.3219
        thresholds:
          high: 7.2
          low: 1
        window:
          offset: 0
          length: 20
    TOON
    assert_equal <<~MARKDOWN.chomp, render(filter: FILTER, format: "md")
      ## normalized_result.blocks

      | offset | length | entropy |
      |--------|--------|---------|
      | 0      | 20     | 4.3219  |

      ## normalized_result.thresholds

      | Key  | Value |
      |------|-------|
      | high | 7.2   |
      | low  | 1     |

      ## normalized_result.window

      | Key    | Value |
      |--------|-------|
      | offset | 0     |
      | length | 20    |
    MARKDOWN
  end

  test "selection preserves nested shapes, accepts negative indices and merges overlaps in source order" do
    rows = (0..3).map { |i| { "a" => i, "b" => i + 1 } }
    value = { "rows" => rows, "title" => "Test" }
    selection = "rows[-1],rows[1,3].a,rows[0,2].b"
    assert_equal [{ "b" => 1 }, rows[1], { "a" => 2 }, rows[3]], JSON.parse(render(value, filter: selection))["rows"]
    assert_equal rows, JSON.parse(render(value, filter: "rows[],rows[1].a"))["rows"]
    assert_equal [rows[0]], JSON.parse(render(value, filter: "rows[,1]"))["rows"]
    assert_equal [1, 2, 3, 4], JSON.parse(render(rows, filter: "b"))
    assert_equal '"Test"', render(value, filter: "title")
    assert_equal "{}", render(value, filter: "missing")
    %w(rows[1.2] rows[1,2,3] rows[abc] rows[1]x]).each do |bad|
      assert_raises(Rea::Error) { render(value, filter: bad) }
    end
  end

  test "JSON Lines preserves context, excludes peer collections and removes raw evidence on projection" do
    evidence = { "evidence_id" => "e", "raw_result" => "raw", "normalized_result" => {
      "page" => { "rows" => [{ "n" => 1 }, { "n" => 2 }], "total" => 10 }, "items" => [3] } }
    filter = "normalized_result.page.rows[-1]"
    lines = render(evidence, format: "jsonl", filter: filter, full: true).lines.map { |line| JSON.parse(line) }
    assert_equal({ "n" => 2 }, lines.first)
    assert_equal "jsonl/v1", lines.last["$rea"]
    assert_equal({ "path" => %w[data normalized_result page rows], "emitted" => 1, "source" => 2, "filter" => filter }, lines.last["records"])
    assert_equal({ "evidence_id" => "e", "normalized_result" => { "page" => { "total" => 10 } } }, lines.last.dig("context", "data"))
    assert_equal "raw", evidence["raw_result"]
    assert_equal "1\n2\n", render([1, 2], format: "jsonl")
    assert_equal "", render([], format: "jsonl")
    assert_raises(Rea::Error) { render(evidence, format: "jsonl") }
    assert_raises(Rea::Error) { render([{ "$rea" => "bad" }], format: "jsonl") }
    assert_raises(Rea::Error) { render(format: "jsonl", filter: "normalized_result.blocks") }
  end

  test "CSV and TSV preserve coverage, pagination, field order, delimiters and line endings" do
    csv = render(format: "csv", filter: "normalized_result.blocks", columns: "offset,length,entropy")
    header, body = csv.split("\r\n", 2)
    assert_equal "offset,length,entropy\r\n0,20,4.3219\r\n", body
    assert_equal @evidence["limitations"], JSON.parse(header.delete_prefix("# rea-delimited-v1 "))["limitations"]
    value = { "coverage" => "outer", "page" => { "rows" => [{ "cell" => "a\tb", "n" => -2 }], "total" => 30, "coverage" => "inner" } }
    tsv = render(value, format: "tsv", filter: "page.rows", columns: "n, cell, absent")
    header, body = tsv.split("\n", 2)
    assert_equal "n\tcell\tabsent\n-2\t\"a\tb\"\t\n", body
    data = JSON.parse(header.delete_prefix("# rea-delimited-v1 "))
    assert_equal "inner", data["coverage"]
    assert_equal 30, data.dig("pagination", "total")
  end

  test "delimited output rejects formulas, nested cells, ambiguous selections and duplicate columns" do
    [" =A1", "-1", "\tname", "@cmd", {}, []].each do |cell|
      value = { "items" => [{ "field" => cell }] }
      assert_raises(Rea::Error) { render(value, format: "csv", filter: "items", columns: "field") }
    end
    assert_raises(Rea::Error) { render(format: "csv", filter: "normalized_result.blocks", columns: "length,length") }
    assert_raises(Rea::Error) { render(format: "tsv", filter: "normalized_result.blocks[0]", columns: "length") }
    assert_raises(Rea::Error) { render(columns: "length") }
  end

  test "discovery uses registered input schemas and supports global flags before commands" do
    document = JSON.parse(cli("--json", "inspect-byte-entropy", "--schema"))
    assert_equal ["path"], document.dig("args", "required")
    assert_includes document.dig("options", "properties", "blockSize", "enum"), 256
    manifest = JSON.parse(cli("--llms-full", "--format=json"))
    assert_equal "incur.v1", manifest["version"]
    assert_equal Rea::Session::TOOLS.size, manifest["commands"].length
    input = manifest["commands"].find { |c| c["name"] == "inspect-evidence-bundle" }
    assert_includes input.dig("schema", "args", "properties", "inputJson", "contentSchema", "required"), "path"
    assert_includes cli("inspect-byte-entropy", "--llms"), "`rea inspect-byte-entropy <path>`"
    assert_includes cli("inspect-byte-entropy", "--llms-full"), "`--block-size`"
  end

  test "token counts and windows match the REA entropy example" do
    assert_equal "17\n", cli("inspect-byte-entropy", @path, "--filter-output", "normalized_result.window", "--token-count")
    assert_equal "normalized_result:\n[truncated: showing tokens 0–5 of 50]", render(filter: FILTER, format: "toon", token_limit: 5)
    assert_equal "\n  blocks[1]{\n[truncated: showing tokens 5–10 of 50]", render(filter: FILTER, format: "toon", token_offset: 5, token_limit: 5)
    assert_includes render(filter: FILTER, format: "toon", token_limit: 5, full: true), "nextOffset: 5"
    assert_raises(Rea::Error) { render(format: "json", token_limit: 1) }
  end

  test "CLI full output retains duration and selected fields and exports complete evidence" do
    file = File.join(@dir, "bundle.json")
    output = cli("inspect-byte-entropy", @path, "--filter-output", "normalized_result.window",
      "--full-output", "--json", "--evidence_output", file)
    document = JSON.parse(output)
    assert document["ok"]
    assert_equal "inspect-byte-entropy", document.dig("meta", "command")
    assert_match(/\A\d+ms\z/, document.dig("meta", "duration"))
    assert_equal({ "normalized_result" => { "window" => { "offset" => 0, "length" => 20 } } }, document["data"])
    assert_equal [@evidence], Rea::Evidence.records(JSON.parse(File.read(file)))
  end

  private

  def render(value = @evidence, **options)
    Rea::Output.render(value, command: "inspect-byte-entropy", duration_ms: 1, **options)
  end

  def cli(*args)
    out, err = capture_io { assert_equal 0, Rea::CLI.new.run(args) }
    assert_empty err
    out
  end
end
