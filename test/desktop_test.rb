require "test_helper"

class DesktopTest < ActiveSupport::TestCase
  def scan(path = @dir, **options)
    record = Rea::Session.new(absolute: true).call("inspect_desktop_application", path: path, detail: "complete", **options)
    Rea::Evidence.verify!(record)["normalized_result"]
  end

  test "an Electron application points to its own app directory and records only observed byte ranges" do
    write("resources/app/package.json", '{"main":"main.js"}')
    write("resources/app/main.js", "local notes")
    write("resources/app-update.yml", "name: Notes")
    bytes = "\x7fELF".b.ljust(120, "\0")
    write("notes", bytes)
    result = scan
    assert_equal ["electron"], result["candidates"].pluck("family")
    assert_equal ["electron-updater configuration"], result["components"].pluck("name")
    assert_equal [File.realpath(File.join(@dir, "resources/app"))], result["next_probes"].pluck("path")
    file = result["files"].find { |row| row["path"] == "notes" }
    assert_equal [0, 108], file["ranges"].pluck("offset")
    assert_equal Digest::SHA256.hexdigest(bytes.byteslice(0, 64)), file.dig("ranges", 0, "sha256")
    assert_equal 76, result.dig("coverage", "bytes_read")
    assert_equal result["root"], scan["root"]
    write("notes", bytes + "extra")
    refute_equal result.dig("root", "snapshot_sha256"), scan.dig("root", "snapshot_sha256")
  end

  test "symlinks never contribute file bytes or directory descendants and special files stay unopened" do
    outside = write("other/resources/app.asar", "notes")
    root = File.join(@dir, "app")
    Dir.mkdir(root)
    File.symlink(File.dirname(outside), File.join(root, "resources"))
    File.symlink(outside, File.join(root, "notes"))
    File.mkfifo(File.join(root, "pipe"))
    result = scan(root)
    assert_equal %w[notes resources], result["files"].pluck("path")
    assert_empty result["candidates"]
    assert_equal ["fifo"], result["omissions"].pluck("kind")
    assert_equal "partial", result.dig("coverage", "status")
    assert_equal 2, result.dig("coverage", "symlinks_not_followed")
    assert_equal 0, result.dig("coverage", "bytes_read")
    assert_raises(Rea::Error) { scan(outside) }
  end

  test "traversal and probe budgets are independent" do
    65.times { |i| write("notes#{i}", "n" * 80) }
    clipped = scan(max_entries: 2)
    assert_equal 2, clipped["files"].length
    assert_equal "partial", clipped.dig("coverage", "status")
    limited = scan(max_probe_bytes: 4096)
    assert_equal 4096, limited.dig("coverage", "bytes_read")
    assert_equal 64, limited.dig("coverage", "files_probed")
    assert_equal 1, limited["files"].count { |row| row["read_status"] == "unavailable" }
    assert_raises(Rea::Error) { scan(max_probe_bytes: 4095) }
    assert_raises(Rea::Error) { scan(max_entries: 100_001) }
  end

  test "native and packaged applications are identified from headers and layout" do
    write("Contents/MacOS/Notes", [0xcffaedfe].pack("N").ljust(80, "\0"))
    write("Contents/Frameworks/QtCore.framework/Info.plist", "<plist/>")
    native = scan
    assert_equal ["native"], native["candidates"].pluck("family")
    assert_equal ["Qt"], native["components"].pluck("name")
    write("assets.pck", "GDPC" + [2, 4, 3, 1].pack("V*"))
    write("data.win", "FORM" + [8].pack("V") + "GEN8" + [0].pack("V"))
    write("Content/Paks/notes.pak", "data")
    packed = scan
    assert_equal %w[godot gamemaker unreal], packed["candidates"].pluck("family")
    godot = packed["files"].find { |row| row["path"] == "assets.pck" }
    assert_equal [4, 3, 1], godot.dig("facts", 0, "value", "engine_version")
  end

  test "dependency declarations stay inert and malformed manifests give partial coverage" do
    write("notes.deps.json", JSON.generate(targets: { "NET7" => { "Notes/1.0" => { runtime: { "Notes.dll" => {} } } } }))
    write("other.deps.json", "{")
    result = scan
    assert_equal "Notes.dll", result.dig("files", 0, "facts", 0, "value", "assets", 0, "file_name")
    assert_equal "partial", result.dig("files", 1, "read_status")
    assert_equal "partial", result.dig("coverage", "status")
  end
end
