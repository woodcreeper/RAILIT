require_relative "test_helper"
require_relative "../lib/rea/clients"

class ClientsTest < ActiveSupport::TestCase
  test "adb version uses the upstream evidence identity without server or device commands" do
    launcher("adb", "version", <<~SH)
      echo 'Android Debug Bridge version 1.0.41'
      echo 'Version 37.0.0-14910828'
      echo 'Installed as /opt/homebrew/bin/adb'
    SH
    with_env("REA_ADB_PATH" => nil, "PATH" => ".:#{@dir}") do
      record = inspect_client("adb")
      assert_equal "ev_70fc8a95a90ee08337ba128d314ea87cf47fc0074a2af67e2f9a7fb675cff42c", record["evidence_id"]
      assert_equal false, record.dig("normalized_result", "contacted_adb_server")
      assert_equal "external-service", record["authority"]
    end
  end

  test "Apktool accepts an absolute launcher and preserves the upstream version warning" do
    path = launcher("my apktool", "--version", "echo 2.10.0")
    with_env("REA_APKTOOL_COMMAND" => path) do
      result = inspect_client("apktool")
      assert_equal({ "command" => path, "command_source" => "environment", "apktool_version" => "2.10.0" },
        result.dig("normalized_result", "client"))
      assert_empty result["limitations"]
      launcher("my apktool", "--version", "echo 2.8.1")
      assert_includes inspect_client("apktool")["limitations"].sole, "2.9.2"
      launcher("my apktool", "--version", "echo 2.6.9")
      assert_raises(Rea::Error) { inspect_client("apktool") }
    end
  end

  test "Wireshark version check records resolved paths and digests for both commands" do
    path = launcher("tshark", "--version", "echo 'TShark (Wireshark) 4.2.1 (local)'")
    info = launcher("capinfos", "--version", "echo 'Capinfos (Wireshark) 5.0.0'")
    with_env("REA_TSHARK_COMMAND" => path, "REA_CAPINFOS_COMMAND" => nil, "PATH" => @dir) do
      result = inspect_client("pcap")
      assert_equal "TShark (Wireshark) 4.2.1 (local)", result.dig("provider", "version")
      client = result.dig("normalized_result", "client")
      assert_equal "environment", client["tshark_source"]
      assert_equal "path", client["capinfos_source"]
      assert_equal File.realpath(info), client["capinfos_resolved_path"]
      assert_equal Digest::SHA256.file(path).hexdigest, client["tshark_sha256"]
      assert_equal "verified", client["capinfos_identity_status"]
      launcher("capinfos", "--version", "echo 'Capinfos (Wireshark) 3.2.1'")
      assert_raises(Rea::Error) { inspect_client("pcap") }
    end
  end

  test "rejects untrusted paths, input arguments, oversized output, timeouts and failing probes" do
    assert_raises(Rea::Error) { Rea::Clients.call("inspect_adb_client", { "path" => "ignored" }) }
    with_env("REA_ADB_PATH" => "relative") { assert_raises(Rea::Error) { inspect_client("adb") } }
    with_env("REA_ADB_PATH" => nil, "PATH" => ".:") { assert_raises(Rea::Error) { inspect_client("adb") } }
    path = launcher("adb", "version", "echo 'Version 1.2.3'; exit 7")
    with_env("REA_ADB_PATH" => path) do
      assert_raises(Rea::Error) { inspect_client("adb") }
      launcher("adb", "version", "echo 'Version 1.2.3'; printf '%70000s' x")
      assert_raises(Rea::Error) { inspect_client("adb") }
      launcher("adb", "version", "exec /bin/sleep 10")
      error = assert_raises(Rea::Error) { Rea::Clients.new.send(:probe, path, "version", 0.05) }
      assert_match(/timed out/, error.message)
      File.chmod(0o777, path)
      assert_raises(Rea::Error) { inspect_client("adb") }
    end
  end

  private

  def inspect_client(id)
    result = Rea::Clients.call("inspect_#{id}_client", {})
    Rea::Evidence.verify!(result)
  end

  def launcher(name, flag, body)
    path = write(name, <<~SH)
      #!/bin/sh
      [ "$#" = 1 ] && [ "$1" = "#{flag}" ] || exit 5
      #{body}
    SH
    File.chmod(0o700, path)
    path
  end

  def with_env(values)
    saved = values.keys.to_h { |key| [key, ENV[key]] }
    ENV.update(values)
    yield
  ensure
    ENV.update(saved)
  end
end
