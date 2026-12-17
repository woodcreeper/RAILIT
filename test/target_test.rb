require_relative "test_helper"

class TargetTest < ActiveSupport::TestCase
  setup do
    @session = Rea::Session.new(absolute: true)
    @path = write("pack.zip", zip("notes.txt" => "hello"))
    @out = File.join(@dir, "result")
  end

  def lifecycle(name, **args)
    @session.call(name, args).fetch("result")
  end

  test "an open target is local to a session and explicit inspection leaves it intact" do
    refute lifecycle("binary_session")["open"]
    assert_raises(Rea::Error) { @session.call("inventory_artifact", {}) }
    expected = { "path" => @path, "sha256" => Digest::SHA256.file(@path).hexdigest,
                 "kind" => "archive", "format" => "zip", "architecture" => nil }
    assert_equal expected, lifecycle("open_binary", path: @path)
    @session.call("inspect_artifact", path: write("other.txt", "unrelated"))
    status = lifecycle("binary_session", detail: "complete", refresh_candidates: true)
    assert_equal expected, status.slice(*expected.keys)
    assert_equal Rea::Session::TOOLS.keys.sort, status.dig("tool_availability", "groups").flat_map { |g| g["names"] }.sort
    assert_raises(Rea::Error) { Rea::Session.new.call("inspect_artifact", {}) }
    result = @session.call("extract_artifact", output_root: @out)
    assert_equal @path, result.dig("subject", "local_path")
    assert_equal "hello", File.read(File.join(@out, "notes.txt"))
    assert_nil lifecycle("close_binary")
    closed = lifecycle("binary_session")
    refute closed["open"]
    refute closed.key?("path")
    assert_operator closed.dig("investigation", "evidence_records"), :>, 0
    assert_raises(Rea::Error) { @session.call("inspect_artifact", {}) }
  end

  test "replaced files and changed directory trees cannot silently change the active target" do
    original = lifecycle("open_binary", path: @path)
    write("pack.zip", zip("new.txt" => "replacement"))
    assert_raises(Rea::Error) { @session.call("inspect_artifact", {}) }
    assert_raises(Rea::Error) { @session.call("extract_artifact", output_root: @out) }
    refute File.exist?(@out)
    refute_equal original["sha256"], lifecycle("open_binary", path: @path)["sha256"]
    path = write("tree/topic", "yes")
    tree = lifecycle("open_binary", path: File.dirname(path))
    assert_equal tree["sha256"], @session.call("inventory_artifact", {}).dig("subject", "identity", "sha256")
    File.write(path, "no")
    assert_raises(Rea::Error) { @session.call("inventory_artifact", {}) }
  end

  test "failed selections preserve the current binding and reject native providers" do
    selected = lifecycle("open_binary", path: @path)
    File.symlink(@path, @out)
    ["relative", @out, File.join(@dir, "missing")].each do |path|
      assert_raises(Rea::Error) { lifecycle("open_binary", path: path) }
    end
    assert_raises(Rea::Error) { lifecycle("open_binary", path: @path, provider_id: "external") }
    assert_equal selected, lifecycle("binary_session").slice(*selected.keys)
  end

  test "atomic canonical export retains all evidence and unknowns and never replaces an existing path" do
    lifecycle("open_binary", path: @path)
    @session.call("inspect_artifact", {})
    @session.call("record_unknown", domain: "archive", question: "Who packed this?", severity: "low")
    lifecycle("close_binary")
    receipt = lifecycle("export_evidence_bundle", path: @out)
    bytes = File.binread(@out)
    assert_equal receipt["bytes"], bytes.bytesize
    assert_equal 0, File.stat(@out).mode & 0o077
    document = JSON.parse(bytes)
    assert_equal document["records"].size, receipt["records"]
    assert_equal 1, receipt["unknowns"]
    assert_equal JSON.generate(document, rfc8785: true), bytes
    copy = Rea::Session.new
    copy.import(@out)
    assert_equal document, copy.call("get_evidence_bundle", {})
    assert_raises(Rea::Error) { lifecycle("export_evidence_bundle", path: @out) }
    assert_raises(Rea::Error) { lifecycle("export_evidence_bundle", path: @out, overwrite: true) }
    assert_equal bytes, File.binread(@out)
    dangling = File.join(@dir, "dangling")
    File.symlink("missing", dangling)
    assert_raises(Rea::Error) { lifecycle("export_evidence_bundle", path: dangling) }
    refute File.exist?(File.join(@dir, "missing"))
    assert_empty Dir.glob(File.join(@dir, ".railit-*"))
  end
end
