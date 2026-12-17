require "tmpdir"

module Rea
  module Darwin
    class Reader
      XCODE = "/Applications/Xcode.app/Contents/Developer/Toolchains/XcodeDefault.xctoolchain/usr/bin"
      TOOLS = {
        "codesign" => ["/usr/bin/codesign"],
        "swift-demangle" => ["#{XCODE}/swift-demangle", "/Library/Developer/CommandLineTools/usr/bin/swift-demangle"]
      }.freeze
      REASON = "Tool exposes no uniform stable version flag; executable SHA-256 is a prelaunch file sample and does not prove atomic OS image binding."
      MAX_OUTPUT = 64 << 20

      attr_reader :provenance

      def initialize(dir, timeout_ms)
        @dir = dir
        @timeout = timeout_ms / 1000.0
        @provenance = []
        @digests = {}
      end

      def snapshot(bytes)
        @path = File.join(@dir, "artifact")
        File.open(@path, "wb", 0o400) { |file| file.write(bytes) }
        raise Error, "Snapshot digest mismatch." unless Digest::SHA256.file(@path).digest == Digest::SHA256.digest(bytes)
      end

      def run(tool, *args)
        binary = TOOLS.fetch(tool).find { |path| File.executable?(path) }
        raise Error, "#{tool} requires macOS with the corresponding developer tools installed." unless binary
        digest = @digests[binary] ||= Digest::SHA256.file(binary).hexdigest
        output = File.join(@dir, "out")
        errors = File.join(@dir, "err")
        args << @path if tool == "codesign"
        pid = Process.spawn({ "HOME" => @dir, "TMPDIR" => @dir, "LC_ALL" => "C" }, binary, *args,
          unsetenv_others: true, chdir: @dir, in: File::NULL, out: output, err: errors, rlimit_fsize: MAX_OUTPUT)
        status = wait_for(pid, tool)
        stdout = Rea.read(output)
        stderr = Rea.read(errors)
        command = [binary, *args]
        command[-1] = "$ARTIFACT" if tool == "codesign"
        @provenance << { "tool" => tool, "command" => command, "tool_version" => nil, "version_reason" => REASON,
          "executable_sha256" => digest, "exit" => { "code" => status.exitstatus, "signal" => nil },
          "stdout_bytes" => stdout.size, "stderr_bytes" => stderr.size }
        raise Error, "#{tool} failed." unless status.success? || (tool == "codesign" && stderr.include?("not signed at all"))
        [stdout, stderr.force_encoding("UTF-8").scrub]
      end

      private

      def wait_for(pid, tool)
        deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + @timeout
        until (done = Process.waitpid2(pid, Process::WNOHANG))
          raise Error, "#{tool} timed out." if Process.clock_gettime(Process::CLOCK_MONOTONIC) >= deadline
          sleep 0.01
        end
        done.last
      ensure
        unless done
          Process.kill("KILL", pid)
          Process.wait(pid)
        end
      end
    end
  end
end
