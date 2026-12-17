module Rea
  class Electron
    NAMES = %w[inspect_electron_fuses].freeze
    PROVIDER = { "id" => "electron-fuses", "name" => "REA Electron fuse reader", "version" => "1" }.freeze
    MARK = "dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX".b.freeze
    FLAGS = %w[RunAsNode EnableCookieEncryption EnableNodeOptionsEnvironmentVariable EnableNodeCliInspectArguments
      EnableEmbeddedAsarIntegrityValidation OnlyLoadAppFromAsar LoadBrowserProcessSpecificV8Snapshot
      GrantFileProtocolExtraPrivileges WasmTrapHandlers].freeze
    STATES = { 48 => "disabled", 49 => "enabled", 114 => "removed" }.freeze
    EFFECTS = {
      3 => %w[node_cli_inspect_arguments honored not_honored],
      0 => %w[electron_run_as_node honored not_honored],
      4 => %w[embedded_asar_integrity_validation enforced not_enforced],
      5 => %w[only_load_app_from_asar restricted_to_app_asar not_restricted_to_app_asar]
    }.freeze
    WINDOW = 262_144
    FRAMEWORK = "Electron Framework.framework"

    def self.call(name, args)
      selected = Rea.path(args.fetch("path")).delete_suffix("/")
      raise Error, "Choose the file or bundle itself." if File.symlink?(selected)
      path = if File.directory?(selected)
        root = File.realpath(selected)
        framework = selected.end_with?(".app") ? File.join(root, "Contents", "Frameworks", FRAMEWORK) : root
        unless File.basename(framework) == FRAMEWORK && File.realpath(framework) == framework
          raise Error, "Expected an embedded Electron framework."
        end
        file = File.realpath(File.join(framework, "Electron Framework"))
        raise Error, "Linked file outside framework." unless file.start_with?(framework + "/")
        file
      else selected
      end
      state = Entropy.snapshot(File.stat(path))
      File.open(path, File::RDONLY | File::NONBLOCK | File::NOFOLLOW) do |io|
        raise Error, "File changed before reading." unless Entropy.snapshot(io.stat) == state
        record = new(io.binmode).scan(name, selected, path)
        raise Error, "File changed while reading." unless Entropy.snapshot(io.stat) == state && Entropy.snapshot(File.stat(path)) == state
        record
      end
    end

    def initialize(io)
      @io = io
      @limits = [
        "Fuse state does not prove the application enables Inspector through other means, such as app.commandLine or a remote-debugging switch in application code.",
        "A missing sentinel means fuse state is unknown, not that every fuse is disabled."
      ]
      @effects = []
      @size = io.size
      raise Error, "Choose an executable of at most 1 GiB." unless @size.between?(28, 1 << 30)
    end

    def scan(name, selected, path)
      header = Native.header(@io.pread([WINDOW, @size].min, 0), file_size: @size)
      raise Error, "Expected a Mach-O, PE or ELF container." unless header
      @format = header["format"]
      parts = header.fetch("slices") { [{ "offset" => 0, "length" => @size, "architecture" => header["architecture"] }] }
      slices = parts.map.with_index do |part, index|
        { "file_offset" => part["offset"], "size" => part["length"], "index" => index,
          "architecture" => part["architecture"], "sentinels" => [] }
      end
      ordered = slices.sort_by { |s| s["file_offset"] }
      ordered.each_cons(2) { |a, b| raise Error, "Overlapping image slices." if a["file_offset"] + a["size"] > b["file_offset"] }
      digest = Digest::SHA256.new
      carry = "".b
      while (chunk = @io.read(WINDOW))
        digest.update(chunk)
        block = carry + chunk
        base = @io.pos - block.size
        offset = 0
        while (match = block.index(MARK, offset))
          at = base + match
          offset = match + MARK.size
          part = ordered.bsearch { |s| s["file_offset"] + s["size"] > at }
          next unless part && at >= part["file_offset"] && at + MARK.size <= part["file_offset"] + part["size"]
          raise Error, "More than 32 fuse markers in one slice." if part["sentinels"].size >= 32
          part["sentinels"] << decode(at, part["file_offset"] + part["size"])
        end
        carry = block.byteslice(-MARK.size + 1, MARK.size - 1) || block
      end
      raise Error, "File changed while reading." unless @io.pos == @size
      locations = [{ "kind" => "artifact-path", "path" => selected }]
      locations << { "kind" => "artifact-path", "path" => path } if path != selected
      slices.each do |part|
        count = part["sentinel_count"] = part["sentinels"].size
        label = "Slice #{part["index"]} at file offset #{part["file_offset"]}"
        @limits << "#{label} contains no Electron fuse sentinel; fuse state for that slice is unknown, not disabled." if count.zero?
        @limits << "#{label} contains #{count} Electron fuse sentinels; every sentinel is reported and none is selected." if count > 1
        part["sentinels"].each do |wire|
          locations << { "kind" => "file-offset", "offset" => wire["sentinel_offset"] }
          describe(part["index"], wire)
        end
      end
      @limits << "The selected file is admitted as one regular file of at most 1 GiB. Sentinel search uses 262144-byte windows, and each slice keeps at most 32 sentinels."
      artifact = { "selected_path" => selected, "resolved_path" => path, "sha256" => digest.hexdigest, "bytes" => @size, "format" => @format }
      report = { "artifact" => artifact, "slices" => slices, "runtime_implications" => @effects, "limitations" => @limits }
      subject = Evidence.subject(path, digest.hexdigest, @format, header["architecture"])
      Evidence.create(subject, name, report, provider: PROVIDER, confidence: "observed", parameters: { "path" => selected },
        locations: locations, limitations: @limits)
    rescue EOFError
      raise Error, "File changed while reading."
    end

    private

    def decode(at, finish)
      start = at + MARK.size
      bytes = finish == start ? "".b : @io.pread([257, finish - start].min, start)
      version, count = bytes.getbyte(0), bytes.getbyte(1)
      flags = (bytes.byteslice(2, count || 0) || "").bytes.map.with_index do |byte, index|
        { "index" => index, "name" => version == 1 ? FLAGS[index] : nil, "raw_byte" => byte, "state" => STATES.fetch(byte, "unknown") }
      end
      { "sentinel_offset" => at, "wire_version" => version, "declared_length" => count, "fuses" => flags, "complete" => count == flags.size }
    end

    def describe(slice, wire)
      at, version = wire.values_at("sentinel_offset", "wire_version")
      label = "Electron fuse wire at file offset #{at}"
      @limits << "#{label} is truncated; fuse bytes past the slice stay unknown." unless wire["complete"]
      return unless version
      unless version == 1
        @limits << "#{label} uses wire version #{version}; version 1 is the only pinned name table, so runtime implications for this wire are unknown."
        return
      end
      EFFECTS.each do |index, (subject, enabled, disabled)|
        state = wire.dig("fuses", index, "state")
        unless state
          @limits << "#{label} does not include fuse index #{index}; that runtime implication is unknown."
          next
        end
        if index == 4 && @format == "elf"
          @limits << "Electron compiles embedded ASAR integrity validation only on macOS and Windows; the observed fuse byte at file offset #{at} does not establish enforcement."
          state = "unknown"
        end
        outcome = state == "unknown" ? state : (state == "enabled" ? enabled : disabled)
        @effects << { "relationship" => "derivation", "slice_index" => slice, "sentinel_offset" => at,
          "subject" => subject, "fuse_index" => index, "outcome" => outcome }
      end
    end
  end
end
