# frozen_string_literal: true

require "tmpdir"

module Rea
  class Clients
    NAMES = %w[inspect_adb_client inspect_apktool_client inspect_pcap_client].freeze
    OUTPUT_LIMIT = 64 << 10
    Selection = Data.define(:path, :command, :source)

    def self.requirement(name)
      tools = case name
      when "inspect_adb_client" then { "adb" => "REA_ADB_PATH" }
      when "inspect_apktool_client" then { "apktool" => "REA_APKTOOL_COMMAND" }
      when "inspect_pcap_client" then { "tshark" => "REA_TSHARK_COMMAND", "capinfos" => "REA_CAPINFOS_COMMAND" }
      end
      tools.each { |tool, key| new.select_tool(tool, key) }
      nil
    rescue Error, SystemCallError => e
      e.message
    end

    def self.call(name, args)
      raise Error, "Client probes take no arguments." unless args == {}
      new.run(name)
    end

    def run(name)
      case name
      when "inspect_adb_client" then adb
      when "inspect_apktool_client" then apktool
      when "inspect_pcap_client" then pcap
      else raise Error, "Unknown client."
      end
    rescue SystemCallError
      raise Error, "Unable to inspect the selected local client."
    end

    private

    def adb
      selected = select_tool("adb", "REA_ADB_PATH")
      output = probe(selected.path, "version", 10)
      version = output[/^Version[ \t]+(\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?)[ \t]*$/, 1]
      unless version || output.match?(/^Android Debug Bridge version[ \t]+\d+\.\d+\.\d+[ \t]*$/)
        raise Error, "Unrecognized adb version."
      end
      client = { "binary_path" => selected.command, "path_source" => selected.source,
        "version" => version, "installed_path" => output[/^Installed as (.+)$/, 1] }
      record("adb", "Android Debug Bridge", version, { "client" => client, "contacted_adb_server" => false })
    end

    def apktool
      selected = select_tool("apktool", "REA_APKTOOL_COMMAND")
      version = first_line(probe(selected.path, "--version", 20))
      parts = /\Av?(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(-[\w.-]+)?(?:\+[\w.-]+)?\z/.match(version)
      raise Error, "Unrecognized Apktool version." unless parts && version.size <= 256
      major, minor, patch = parts.captures.first(3).map(&:to_i)
      prerelease = parts[4] && !version.end_with?("-dirty")
      patch -= 1 if prerelease
      raise Error, "Apktool 2.7.0 or later is required." if ([major, minor, patch] <=> [2, 7, 0]).negative?
      warnings = []
      if ([major, minor, patch] <=> [2, 9, 2]).negative?
        warnings << advisory(version, "2.9.2", "CVE-2024-21633", "GHSA-2hqv-2xv4-5h5w")
      elsif major == 3 && minor.zero? && patch < 2
        warning = advisory(version, "3.0.2", "CVE-2026-39973", "GHSA-m8mh-x359-vm8m")
        warning += " Inclusion of the 3.0.0 release line is source-derived; the advisory lists 3.0.1." if parts[3] == "0"
        warnings << warning
      end
      client = { "command" => selected.command, "command_source" => selected.source, "apktool_version" => version }
      record("apktool", "Apktool", version, { "client" => client }, warnings)
    end

    def advisory(version, fix, issue, slug)
      "Reported apktool version #{JSON.generate(version)} predates the upstream #{fix} fix for #{issue} " \
        "(decoded resource paths could escape the output directory). Verify the selected decoder's patches " \
        "before decoding untrusted APKs; launcher version alone does not establish engine contents or downstream " \
        "backports. https://github.com/iBotPeaches/Apktool/security/advisories/#{slug}"
    end

    def pcap
      client = {}
      tools = %w[tshark capinfos].to_h { |tool| [tool, select_tool(tool, "REA_#{tool.upcase}_COMMAND")] }
      tools.each do |tool, selected|
        resolved = File.realpath(selected.path)
        digest = executable_digest(resolved)
        version = first_line(probe(selected.path, "--version", 20))
        unless File.realpath(selected.path) == resolved && executable_digest(resolved) == digest
          raise Error, "Wireshark executable changed during the version check."
        end
        unless version.match?(/\A#{tool} \(Wireshark\) [45]\.\d+\.\d+/i)
          raise Error, "Expected Wireshark 4.x or 5.x #{tool}."
        end
        client.merge!("#{tool}_command" => selected.path, "#{tool}_source" => selected.source,
          "#{tool}_version" => version, "#{tool}_resolved_path" => resolved, "#{tool}_sha256" => digest,
          "#{tool}_identity_status" => "verified")
      end
      record("pcap", "Packet capture analysis", client["tshark_version"], { "client" => client })
    end

    def record(id, name, version, result, warnings = [])
      provider = { "id" => id, "name" => name, "version" => version }
      Evidence.create(Unknowns::SUBJECT, "inspect_#{id}_client", result, provider: provider,
        confidence: "observed", authority: id == "adb" ? "external-service" : "analyst-inference", limitations: warnings)
    end

    def first_line(output)
      output.each_line.map(&:strip).find { |line| !line.empty? }.to_s
    end

    def executable_digest(path)
      Digest::SHA256.hexdigest(Rea.read(path, limit: 64 << 20))
    end

    # Executables come only from the host environment. No request or target path
    # is accepted as a command, a directory to search, or an argument.
    def select_tool(tool, key)
      configured = ENV[key].to_s
      if configured.strip.empty?
        roots = ENV.fetch("PATH", "").split(File::PATH_SEPARATOR).select { |dir| dir.start_with?("/") }
        path = roots.lazy.map { |dir| File.join(dir, tool) }.find { |file| File.file?(file) && File.executable?(file) }
        selection = Selection.new(path, tool, "path")
      else
        raise Error, "Set #{key} to an absolute executable path." unless configured.start_with?("/")
        selection = Selection.new(configured, configured, "environment")
      end
      path = selection.path
      if path && File.file?(path) && File.executable?(path)
        stat = File.stat(path)
        return selection if [0, Process.euid].include?(stat.uid) && !stat.world_writable? &&
          !File.world_writable?(File.dirname(File.realpath(path)))
      end
      raise Error, "No trusted local #{tool} executable found. Check #{key} or PATH."
    end
    public :select_tool

    # Isolate local preferences, disable stdin and limit even failed probes.
    def probe(binary, flag, seconds)
      Dir.mktmpdir("railit-version") do |dir|
        out = File.join(dir, "stdout")
        err = File.join(dir, "stderr")
        env = { "HOME" => dir, "TMPDIR" => dir, "WIRESHARK_CONFIG_DIR" => dir,
          "LC_ALL" => "C", "PATH" => "/usr/bin:/bin:/usr/sbin:/sbin" }
        pid = Process.spawn(env, binary, flag, chdir: dir, unsetenv_others: true, pgroup: true,
          in: File::NULL, out: out, err: err, rlimit_fsize: OUTPUT_LIMIT + 1)
        raise Error, "Client version check failed." unless wait_for(pid, seconds).success?
        raise Error, "Client version output too large." if File.size(out) + File.size(err) > OUTPUT_LIMIT
        output = Rea.read(out, limit: OUTPUT_LIMIT).force_encoding("UTF-8")
        raise Error, "Invalid client version output." unless output.valid_encoding? && !output.include?("\0")
        output.gsub("\r\n", "\n")
      end
    end

    def wait_for(pid, seconds)
      waiter = Process.detach(pid)
      raise Error, "Client version check timed out." unless waiter.join(seconds)
      waiter.value
    ensure
      if waiter&.alive?
        begin
          Process.kill("KILL", -pid)
        rescue Errno::ESRCH
          # Exited between the deadline and cleanup.
        end
        waiter.join(1)
      end
    end
  end
end
