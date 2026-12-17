require_relative "test_helper"

class ExtractionTest < ActiveSupport::TestCase
  setup do
    @archive = write("demo.zip", zip("docs/note.txt" => "hello", "copy.txt" => "hello", "empty.txt" => ""))
    @output = File.join(@dir, "out")
  end

  def extract(path = @archive, ids: nil, output: @output)
    record = Rea::Extraction.call(path, output_root: output, occurrence_ids: ids)
    Rea::Evidence.verify!(record).fetch("normalized_result")
  end

  def member_ids(path)
    report = inspect_path(path, operation: "inventory_artifact")
    report["normalized_result"]["occurrences"].to_h { |r| r.values_at("logical_path", "occurrence_id") }
  end

  test "extracts only requested files and commits the selection independently of the destination" do
    ids = member_ids(@archive).values_at("empty.txt", "docs/note.txt")
    result = extract(ids: ids)
    assert_equal ["docs/note.txt", "empty.txt"], result["artifacts"].pluck("relative_path")
    assert_equal ids.sort, result.dig("extraction_manifest", "selected_occurrence_ids")
    assert_equal [5, 0], result["artifacts"].pluck("bytes_written")
    assert_equal "hello", File.binread(File.join(@output, "docs/note.txt"))
    refute File.exist?(File.join(@output, "copy.txt"))
    assert_equal 0, File.stat(@output).mode & 0o077
    assert_equal 0, File.stat(File.join(@output, "docs/note.txt")).mode & 0o177
    second = extract(ids: ids.reverse, output: File.join(@dir, "second"))
    assert_equal result["extraction_manifest"], second["extraction_manifest"]
  end

  test "copies local directories without links or self-inclusion" do
    source = File.join(@dir, "src")
    write("src/.meta", "tree")
    write("src/lib/a", "data")
    assert_raises(Rea::Error) { extract(source, output: File.join(source, "inside")) }
    refute File.exist?(File.join(source, "inside"))
    assert_equal [".meta", "lib/a"], extract(source)["artifacts"].pluck("relative_path")
    File.symlink(source, File.join(@dir, "alias"))
    assert_raises(Rea::Error) { extract(File.join(@dir, "alias/"), output: File.join(@dir, "alias-copy")) }
    File.symlink(@archive, File.join(source, "link"))
    assert_raises(Rea::Error) { extract(source, output: File.join(@dir, "linked")) }
  end

  test "empty, duplicate, unknown and non-regular selections are refused before writing" do
    ids = member_ids(@archive)
    [false, [], [ids["."]], [ids["copy.txt"]] * 2, [ids["copy.txt"], "occ_#{'0' * 64}"]].each do |selection|
      assert_raises(Rea::Error) { extract(ids: selection) }
      refute File.exist?(@output)
    end
    assert_raises(Rea::Error) { extract(write("plain", "not an archive")) }
    refute File.exist?(@output)
  end

  test "output must be fresh with a real parent" do
    write("out/copy.txt", "owned")
    assert_raises(Rea::Error) { extract }
    assert_equal "owned", File.binread(File.join(@output, "copy.txt"))
    assert_raises(Rea::Error) { extract(output: "relative") }
    assert_raises(Rea::Error) { extract(output: File.join(@dir, "missing/out")) }
    File.symlink("missing", File.join(@dir, "alias"))
    assert_raises(Rea::Error) { extract(output: File.join(@dir, "alias")) }
    assert File.symlink?(File.join(@dir, "alias"))
  end

  test "temporary output persists and has digested files" do
    result = extract(output: nil)
    root = result["output_root"]
    assert_equal 3, result["artifacts"].size
    assert_equal Digest::SHA256.file(File.join(root, "copy.txt")).hexdigest, result["artifacts"].first["sha256"]
  ensure
    FileUtils.remove_entry(root) if root
  end

  test "invalid archives never publish or escape the output root" do
    ["C:/outside", "../outside", "a/../../outside"].each do |name|
      assert_raises(Rea::Error) { extract(write("invalid.zip", zip(name => "forbidden"))) }
    end
    collision = write("conflict.zip", zip("before" => "ok", "x" => "ok", "x/y/z" => "invalid"))
    assert_raises(Rea::Error) { extract(collision) }
    refute File.exist?(@output)
    refute File.exist?(File.join(@dir, "outside"))
    corrupt = File.binread(@archive)
    offset = corrupt.index("PK\x01\x02") + 16
    corrupt.setbyte(offset, corrupt.getbyte(offset) ^ 1)
    assert_raises(Rea::Error) { extract(write("broken.zip", corrupt)) }
    refute File.exist?(@output)
  end

  test "stored and gzip tar readers check headers, payloads and paths" do
    require "rubygems/package"
    io = StringIO.new("".b)
    Gem::Package::TarWriter.new(io) do |tar|
      tar.add_file_simple("./content.txt", 0o644, 5) { |f| f.write("hello") }
    end
    payload = io.string
    compressed = Zlib.gzip(payload)
    result = extract(write("bundle.tgz", compressed))
    assert_equal "hello", File.binread(File.join(result["output_root"], "content.txt"))
    payload.setbyte(0, 88)
    compressed.setbyte(-8, compressed.getbyte(-8) ^ 1)
    [compressed, payload].each do |broken|
      assert_raises(Rea::Error) { extract(write("broken.tar", broken), output: File.join(@dir, "bad")) }
      refute File.exist?(File.join(@dir, "bad"))
    end
  end

  def asar_header(files)
    json = JSON.generate(files: files)
    payload = json.ljust((json.size + 3) / 4 * 4, "\0")
    [4, payload.size + 8, payload.size + 4, json.size].pack("V*") + payload
  end

  test "ASAR inventory identity matches REA for a nested member" do
    prefix = asar_header("lib" => { files: { "file" => { size: 2, offset: "0" } } })
    report = inspect_path(write("source.asar", prefix + "hi"), operation: "inventory_artifact")
    assert_equal "ev_4fa9e12e04d4f27aa8e891c34b0401767beb24f2f3876156d8ccd871cb438d6a", report["evidence_id"]
  end

  test "ASAR integrity applies even to unselected files" do
    record = { size: 4, offset: "0", integrity: { algorithm: "SHA256", hash: Digest::SHA256.hexdigest("good") } }
    prefix = asar_header("a" => record, "b" => { size: 1, offset: "4" })
    path = write("data.asar", prefix + "goodb")
    id = member_ids(path)["b"]
    assert_equal ["b"], extract(path, ids: [id])["artifacts"].pluck("relative_path")
    write("data.asar", prefix + "bad!b")
    error = assert_raises(Rea::Error) { extract(path, ids: [id], output: File.join(@dir, "bad")) }
    assert_match(/integrity/, error.message)
  end
end
