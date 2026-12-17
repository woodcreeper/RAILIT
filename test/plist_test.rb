require_relative "test_helper"

class PlistTest < ActiveSupport::TestCase
  def binary(*objects)
    bytes = +"bplist00".b
    offsets = objects.map { |object| pos = bytes.size; bytes << object.b; pos }
    table = bytes.size
    bytes << offsets.pack("C*") << [1, 1, objects.size, 0, table].pack("x6CCQ>3")
  end

  test "reads bundle metadata and lossless XML values without launching the bundle" do
    path = write("Notes.app/Contents/Info.plist", <<~XML)
      <?xml version="1.0" encoding="UTF-8"?>
      <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
      <plist version="1.0"><dict>
        <key>CFBundleIdentifier</key><string>org.example.notes</string>
        <key>items</key><array><true/><false/><integer>9007199254740994</integer>
        <data>aGk=</data><date>2026-01-01T00:00:00Z</date></array>
        <key>UIApplicationSceneManifest</key><dict><key>CPSupportsDashboardNavigationScene</key><true/></dict>
      </dict></plist>
    XML
    record = Rea::Plist.call(File.join(@dir, "Notes.app"))
    result = Rea::Evidence.verify!(record)["normalized_result"]
    assert_equal "org.example.notes", result.dig("bundle", "identifier")
    assert_equal "9007199254740994", result.dig("value", "items", 2, "decimal")
    assert_equal "aGk=", result.dig("value", "items", 3, "base64")
    assert_equal "2026-01-01T00:00:00.000Z", result.dig("value", "items", 4, "iso8601")
    assert result.dig("carplay", "declared")
    assert_empty result["provenance"]
    assert_equal Digest::SHA256.file(path).hexdigest, result["source_sha256"]
    linked = File.join(@dir, "linked.plist")
    File.symlink(path, linked)
    assert_raises(Rea::Error) { Rea::Plist.call(linked) }
  end

  test "binary references are interpreted as plain data" do
    bytes = binary("\xD1\x01\x02", "\x55notes", "\xA3\x03\x04\x03", "\x61\x00A", "\x10\xFE")
    path = write("notes.plist", bytes)
    session = Rea::Session.new(absolute: true)
    session.call("open_binary", path: path)
    record = session.call("inspect_plist", {})
    assert_equal ["A", 254, "A"], record.dig("normalized_result", "value", "notes")
    assert_equal "binary", record.dig("normalized_result", "format")
    write("notes.plist", "<plist><string>replacement</string></plist>")
    assert_raises(Rea::Error) { session.call("inspect_plist", {}) }
  end

  test "rejects entities, malformed dictionaries, cyclic references, UIDs and excessive nesting" do
    [
      '<!DOCTYPE plist [<!ENTITY sample "no">]><plist><string>&sample;</string></plist>',
      "<plist><dict><key>x</key></dict></plist>",
      "<plist><dict><key>x</key><true/><key>x</key><false/></dict></plist>",
      "<plist>#{'<array>' * 50}#{'</array>' * 50}</plist>",
      "bplist00",
      binary("\xA1\x00"),
      binary("\x80\x00"),
      binary("\xA1\x03"),
      binary("\x5F\x12\xFF\xFF\xFF\xFF")
    ].each do |bad|
      assert_raises(Rea::Error) { Rea::Plist.call(write("bad.plist", bad)) }
    end
  end
end
