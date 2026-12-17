module Rea
  # The directory snapshot commits to observed metadata and the exact ranges read.
  class Desktop
    NAMES = %w[inspect_desktop_application].freeze
    SELECTED = %r{(?:\.(?:exe|dll|so|dylib|pck|utoc|bundle|ab|unity3d|deps\.json)|(?:\A|/)(?:global-metadata\.dat|data\.win|game\.(?:unx|ios))|(?:\A|/)Contents/MacOS/[^/]+|\A(?:usr/)?bin/[^/.]+|\A[^/.]+)\z}i
    MACH = %w[feedface feedfacf cefaedfe cffaedfe cafebabe cafebabf bebafeca bfbafeca].freeze
    LIMITATIONS = [
      "Runtime candidates and component markers do not establish loaded code, execution, or build correspondence.",
      "The directory SHA-256 commits only to retained paths, omission kinds, available filesystem metadata and read-range digests, not to every file's contents. Unread bytes are unknown.",
      "Special-entry payloads are not read. Their paths and kinds are retained; other special-entry metadata is unavailable in this report.",
      "Child symlinks are not followed. Executable section-embedded PCKs without a trailer and encrypted contents remain unexamined.",
      "This is a sequence of stable entry observations, not an atomic snapshot of the entire directory.",
      "Unity reference decoding stops after a witness in each Data/Managed directory; other assemblies' references are unexamined. Header facts remain per-file."
    ].freeze

    def self.call(name, args)
      new(args).report(name)
    rescue SystemCallError => e
      raise Error, "Cannot inspect application directory. #{e.message}"
    end

    def initialize(args)
      @caller = args["path"]
      @path = Rea.path(@caller)
      @root = File.realpath(@path)
      @stat = File.lstat(@root)
      raise Error, "Choose a desktop application directory." unless @stat.directory?
      @limits = { "max_entries" => args.fetch("max_entries", 20_000), "max_probe_bytes" => args.fetch("max_probe_bytes", 8 << 20) }
      unless (1..100_000).include?(@limits["max_entries"]) && (4096..(64 << 20)).include?(@limits["max_probe_bytes"]) &&
          @limits.values.all?(Integer)
        raise Error, "Invalid desktop entry or probe limit."
      end
      @identity = { "device" => @stat.dev.to_s, "inode" => @stat.ino.to_s }
      @namespace = "dsr_#{Evidence.digest("canonical_path" => @root, "identity" => @identity)}"
      @files, @omissions, @limitations = [], [], LIMITATIONS.dup
      @entries = @bytes = @probed = @links = 0
      @remaining = (32 << 20) - 1024 - (@path.bytesize + @root.bytesize) * 2
    end

    def report(name)
      reason = catch(:limit) { walk }
      check_directory(@root, @stat)
      raise Error, "Application path changed during inspection." unless File.realpath(@path) == @root
      @limitations << reason if reason
      @files.sort_by! { |row| row["path"].encode("UTF-16BE") }
      @omissions.sort_by! { |row| row["path"].encode("UTF-16BE") }
      snapshot = { "root_namespace_id" => @namespace, "files" => @files.map { |row| row.slice("file_id", "bytes", "ranges") },
        "omissions" => @omissions.map { |row| row["omission_id"] } }
      root = { "path" => @path, "canonical_path" => @root, "namespace_id" => @namespace, "identity" => @identity,
        "snapshot_sha256" => Evidence.digest(snapshot), "identity_scope" => "examined-metadata-and-read-ranges" }
      partial = @limitations.size > LIMITATIONS.size || @omissions.any? || @files.any? { |row| row["issues"].any? }
      coverage = { "status" => partial ? "partial" : "complete-within-scan", "entries_examined" => @entries,
        "files_probed" => @probed, "bytes_read" => @bytes, "symlinks_not_followed" => @links,
        "special_entries_omitted" => @omissions.size, "limits" => @limits }
      result = { "root" => root, "files" => @files, "omissions" => @omissions, **classify,
        "coverage" => coverage, "limitations" => @limitations }
      subject = { "identity" => { "kind" => "unknown", "reason" => "not-observed" }, "name" => nil, "local_path" => nil }
      Evidence.create(subject, name, result, provider: Inventory::PROVIDER, confidence: "observed", authority: "analyst-inference",
        parameters: { "path" => @path, **@limits }, limitations: @limitations, caller_input_path: @caller,
        locations: [{ "kind" => "artifact-path", "path" => @path }])
    end

    private

    def reserve(bytes)
      @remaining -= bytes
      throw :limit, "Directory metadata reached the 32 MiB representation budget; remaining entry and omission facts are unavailable." if @remaining.negative?
    end

    def check_directory(directory, stat)
      current = File.lstat(directory)
      unless current.directory? && current.dev == stat.dev && current.ino == stat.ino && File.realpath(directory) == directory
        raise Error, "Directory changed during inspection."
      end
    end

    def walk
      pending = [[@root, @stat]]
      invalid = 0
      until pending.empty?
        dir, stat = pending.pop
        check_directory(dir, stat)
        children = []
        Dir.each_child(dir, encoding: "UTF-8") do |name|
          throw :limit, "Directory traversal reached max_entries; unvisited paths and candidate families remain unknown." if @entries >= @limits["max_entries"]
          @entries += 1
          unless name.valid_encoding?
            invalid += 1
            @first_invalid ||= name.unpack1("H*")
            next
          end
          check_directory(dir, stat)
          local = File.join(dir, name)
          path = local.delete_prefix(File.join(@root, ""))
          metadata = File.lstat(local)
          reserve(1024 + 2 * (path.bytesize + local.bytesize))
          kind = metadata.symlink? ? "symlink" : metadata.ftype
          basis = { "root_namespace_id" => @namespace, "path" => path, "kind" => kind }
          unless %w[directory file symlink].include?(kind)
            @omissions << { "omission_id" => "dso_#{Evidence.digest(basis)}", "path" => path, "kind" => kind }
            next
          end
          identity = metadata.file? ? file_identity(metadata) : nil
          row = { "file_id" => "dsf_#{Evidence.digest(basis.merge("identity" => identity))}", "path" => path,
            "local_path" => local, "kind" => kind, "bytes" => metadata.file? ? metadata.size : nil, "identity" => identity,
            "read_status" => "not-selected", "ranges" => [], "facts" => [], "issues" => [] }
          @files << row
          children << [local, metadata] if metadata.directory?
          @links += 1 if metadata.symlink?
          next unless metadata.file?
          conventions(row)
          probe(row) if (metadata.mode & 0o111).positive? || SELECTED.match?(path)
        end
        check_directory(dir, stat)
        pending.concat(children.reverse)
      end
      @limitations << "Directory contains #{invalid} entry name(s) that are not valid UTF-8; no filesystem operations were performed for them. First raw basename bytes: #{@first_invalid}." if invalid.positive?
      nil
    end

    def file_identity(stat)
      { "device" => stat.dev.to_s, "inode" => stat.ino.to_s, "size" => stat.size.to_s, "mode" => stat.mode.to_s,
        "mtime_ns" => (stat.mtime.to_i * 1_000_000_000 + stat.mtime.nsec).to_s,
        "ctime_ns" => (stat.ctime.to_i * 1_000_000_000 + stat.ctime.nsec).to_s }
    end

    def fact(row, kind, value, offset = 0)
      reserve(1536 + row["local_path"].bytesize * 4 + JSON.generate(value).bytesize * 12)
      row["facts"] << { "kind" => kind, "offset" => offset, "value" => value }
    end

    def conventions(row)
      path = row["path"]
      case path
      when %r{(?:\A|/)resources/(?:default_)?app\.asar\z}i then fact(row, "electron-asar-convention", path, nil)
      when %r{(?:\A|/)resources/app/package\.json\z}i then fact(row, "electron-app-directory-convention", path, nil)
      when %r{(?:\A|/)content/paks/.+\.(?:utoc|pak)\z}i then fact(row, "unreal-container-convention", path, nil)
      when %r{(?:\A|/)(?:gameassembly\.(?:dll|so|dylib)|libil2cpp\.so)\z}i then fact(row, "il2cpp-library-convention", path, nil)
      end
    end

    def probe(row)
      row["read_status"] = "unavailable"
      if @bytes >= @limits["max_probe_bytes"]
        row["issues"] << "Probe byte budget exhausted; bytes were not inspected."
        return
      end
      @probed += 1
      local = row["local_path"]
      File.open(local, File::RDONLY | File::NONBLOCK | File::NOFOLLOW) do |io|
        raise IOError unless io.stat.file? && file_identity(io.stat) == row["identity"] && File.realpath(local) == local
        issue = catch(:issue) { headers(io.binmode, row); nil }
        raise IOError unless file_identity(io.stat) == row["identity"] && File.realpath(local) == local && file_identity(File.lstat(local)) == row["identity"]
        row["issues"] << issue if issue
        row["read_status"] = row["issues"].empty? ? "examined" : "partial" if row["ranges"].any?
      end
    rescue SystemCallError, IOError
      row["facts"].reject! { |fact| fact["offset"] }
      row["ranges"].clear
      row["issues"] << "File changed or became unavailable during inspection."
    end

    def read(io, row, offset, bytes)
      throw :issue, "Declared byte range lies outside the file" unless offset >= 0 && bytes >= 0 && offset + bytes <= row["bytes"]
      throw :issue, "Directory probe byte budget exhausted" if @bytes + bytes > @limits["max_probe_bytes"]
      reserve(256)
      value = bytes.zero? ? "".b : io.pread(bytes, offset)
      @bytes += value.bytesize
      raise IOError unless value.bytesize == bytes
      row["ranges"] << { "offset" => offset, "bytes" => bytes, "sha256" => Digest::SHA256.hexdigest(value) }
      value
    end

    def headers(io, row)
      size = row["bytes"]
      data = read(io, row, 0, [size, 64].min)
      signature = data.byteslice(0, 4).unpack1("H*")
      case signature
      when "7f454c46", *MACH
        format = signature == "7f454c46" ? "elf" : "mach-o"
        fact(row, "native-image-header", { "format" => format, "signature" => signature })
      when "af1bb1fa"
        fact(row, "il2cpp-metadata-header", { "magic" => "0xfab11baf", "raw_version" => data.unpack1("@4l<") }) if size >= 8
      when "47445043" then pck(row, data, 0) if size >= 20
      when "464f524d"
        length, chunk = data.unpack("@4V@12V") if size >= 16
        if length && data.byteslice(8, 4) == "GEN8" && length.between?(8, size - 8) && chunk <= length - 8
          fact(row, "gamemaker-form-header", { "container" => "FORM", "first_chunk" => "GEN8" })
        end
      end
      fact(row, "unreal-container-convention", { "format" => "IoStore TOC" }) if data.start_with?("-==--==--==--==-")
      unityfs(io, row, data) if data.start_with?("UnityFS\0")
      windows(io, row, data) if data.start_with?("MZ") && size >= 64
      if (format || data.start_with?("MZ")) && size >= 12
        trailer = read(io, row, size - 12, 12)
        if trailer.end_with?("GDPC")
          length = trailer.unpack1("Q<")
          throw :issue, "Embedded PCK trailer declares an invalid pack extent" unless length.between?(20, size - 12)
          offset = size - 12 - length
          pck(row, read(io, row, offset, 20), offset)
        end
      end
      dependencies(io, row, data) if row["path"].downcase.end_with?(".deps.json") && size.positive?
    end

    def pck(row, data, offset)
      throw :issue, "Embedded PCK trailer does not locate a pack header" unless data.start_with?("GDPC")
      version, *engine = data.unpack("@4V4")
      fact(row, "godot-pck-header", { "pack_version" => version, "engine_version" => engine,
        "placement" => offset.zero? ? "standalone" : "embedded-trailer" }, offset)
    end

    def unityfs(io, row, data)
      2.times do
        engine = data.index("\0", 12)
        tail = data.index("\0", engine + 1) if engine
        if tail && tail + 21 <= data.size
          name = data.byteslice(engine + 1...tail).force_encoding("UTF-8")
          return unless name.valid_encoding? && engine < 1036 && tail - engine <= 1024
          declared, flags = data.unpack("@#{tail + 1}Q>x8N")
          fact(row, "unityfs-header", { "format_version" => data.unpack1("@8N"), "engine_version" => name,
            "flags" => flags, "declared_size" => declared <= 2**53 - 1 ? declared : nil })
          return
        end
        extra = [row["bytes"], 2080].min - data.size
        return unless extra.positive?
        data += read(io, row, data.size, extra)
      end
    end

    def windows(io, row, data)
      offset = data.unpack1("@60V")
      return if offset.zero?
      return row["issues"] << "MZ Windows new-header candidate is unresolved" unless offset.between?(64, row["bytes"] - 4)
      coff = read(io, row, offset, [24, row["bytes"] - offset].min)
      return unless coff.start_with?("PE\0\0") && coff.size == 24
      length = coff.unpack1("@20v")
      throw :issue, "PE optional header exceeds the supported format bound" if length > 4096
      header = read(io, row, offset + 24, length)
      base = { 0x10b => 96, 0x20b => 112 }[header.unpack1("v")]
      throw :issue, "Missing or unsupported PE optional header." unless base && length >= base
      fact(row, "native-image-header", { "format" => "pe", "machine" => coff.unpack1("@4v") }, offset)
      cli = base + 14 * 8
      return unless header.unpack1("@#{base - 4}V") >= 15 && length >= cli + 8
      rva, size = header.unpack("@#{cli}V2")
      return if rva.zero? || size.zero?
      fact(row, "pe-cli-directory", { "rva" => rva, "bytes" => size }, offset + 24 + cli)
      row["issues"] << "Managed resource and assembly reference tables are unexamined."
    end

    def dependencies(io, row, data)
      throw :issue, "Dependency manifest exceeds the 4 MiB parser budget." if row["bytes"] > (4 << 20)
      data += read(io, row, data.size, row["bytes"] - data.size) if data.size < row["bytes"]
      manifest = JSON.parse(data)
      targets = manifest["targets"] if manifest.is_a?(Hash)
      throw :issue, ".deps.json manifest is missing a targets object." unless targets.is_a?(Hash)
      runtime = manifest["runtimeTarget"]
      runtime = runtime["name"] if runtime.is_a?(Hash)
      assets = []
      budget = @remaining / 12
      targets.each do |name, libs|
        next unless libs.is_a?(Hash)
        libs.each do |library, groups|
          next unless groups.is_a?(Hash)
          %w[runtime native resources].each do |group|
            next unless groups[group].is_a?(Hash)
            groups[group].each_key do |path|
              budget -= name.bytesize + library.bytesize + 2 * path.bytesize + 160
              throw :issue, "Dependency manifest exceeds the retained metadata budget." if budget.negative?
              assets << { "target" => name, "library" => library, "asset_path" => path, "file_name" => path.split(/[\\\/]/).last,
                "asset_kind" => group.delete_suffix("s") }
            end
          end
        end
      end
      fact(row, "dotnet-deps-manifest", { "runtime_target" => runtime.is_a?(String) ? runtime : nil, "targets" => targets.keys, "assets" => assets })
    rescue JSON::ParserError
      throw :issue, "Invalid .deps.json JSON: Unexpected JSON token"
    end

    COMPONENTS = [
      ["Qt", "ui-framework", %r{(?:(?:lib)?qt[56]?core[^/]*\.(?:dll|so(?:\.\d+)*|dylib)|qtcore\.framework|platforms/(?:lib)?q(?:windows|xcb|cocoa|wayland|offscreen|minimal)[^/]*\.(?:dll|so|dylib)|qt\.conf)}],
      ["SDL", "ui-framework", /(?:(?:lib)?sdl[23]?(?:-[0-9.]+)?\.(?:dll|so(?:\.\d+)*|dylib)|sdl[23]\.framework)/],
      ["wxWidgets", "ui-framework", %r{(?:lib)?wx_?(?:msw|gtk[23]u?|base|osx)[^/]*\.(?:dll|so(?:\.\d+)*|dylib)}],
      ["GTK", "ui-framework", %r{libgtk-[34][^/]*\.(?:dll|so(?:\.\d+)*|dylib)}],
      ["Microsoft Visual C++ runtime", "runtime-library", /(?:vcruntime140(?:_1)?|msvcp140(?:_[0-9a-z_]+)?|concrt140|ucrtbase)\.dll/],
      ["Sentry", "crash-reporting", /(?:(?:lib)?sentry\.(?:dll|so|dylib)|sentry\.framework)/],
      ["BugSplat", "crash-reporting", /(?:bugsplat(?:rc)?(?:64)?\.dll|bssndrpt(?:64)?\.exe)/],
      ["Firebase Crashlytics", "crash-reporting", /(?:firebase)?crashlytics\.framework/],
      ["Bugsnag", "crash-reporting", /bugsnag\.(?:dll|framework)/],
      ["App Center Crashes", "crash-reporting", /(?:microsoft\.appcenter\.crashes\.dll|appcentercrashes\.framework)/],
      ["App Center Analytics", "analytics", /(?:microsoft\.appcenter\.analytics\.dll|appcenteranalytics\.framework)/],
      ["Firebase Analytics", "analytics", /firebaseanalytics\.framework/],
      ["Mixpanel", "analytics", /mixpanel\.framework/],
      ["Sparkle", "auto-update", /sparkle\.framework/],
      ["WinSparkle", "auto-update", /winsparkle\.dll/],
      ["electron-updater configuration", "auto-update", %r{resources/app-update\.yml}]
    ].map { |name, category, marker| [name, category, %r{(?:\A|/)(?:#{marker.source})\z}i] }.freeze

    def components
      COMPONENTS.filter_map do |name, category, marker|
        basis = @files.filter_map do |row|
          next if name == "electron-updater configuration" && row["kind"] != "file"
          row["file_id"] if marker.match?(row["path"])
        end
        next if basis.empty?
        props = { "name" => name, "category" => category, "basis_file_ids" => basis, "confidence" => "inferred", "runtime_presence" => "unknown" }
        { "component_id" => "dsm_#{Evidence.digest(props)}", **props }
      end
    end

    def candidate(family, rows, rationale, confidence = "inferred")
      return if rows.empty?
      props = { "family" => family, "confidence" => confidence, "basis_file_ids" => rows.map { |row| row["file_id"] }.uniq.sort, "rationale" => rationale }
      @candidates << { "candidate_id" => "dsc_#{Evidence.digest(props)}", **props }
    end

    def suggest(operation, row, rationale, priority = "application")
      props = { "operation" => operation, "path" => row["local_path"], "file_id" => row["file_id"],
        "rationale" => rationale, "confidence" => "inferred", "priority" => priority }
      @probes << { "probe_id" => "dsp_#{Evidence.digest(props)}", **props }
    end

    def classify
      @candidates, @probes = [], []
      by_kind = Hash.new { |h, k| h[k] = [] }
      dirs = {}
      @files.each do |row|
        dirs[row["path"]] = row if row["kind"] == "directory"
        row["facts"].map { |f| f["kind"] }.uniq.each { |kind| by_kind[kind] << row }
      end
      archives, manifests = by_kind.values_at("electron-asar-convention", "electron-app-directory-convention")
      candidate("electron", archives + manifests, "An app.asar, or an app folder with a package.json, in a resources directory suggests an Electron application; archive validity and execution are unverified.")
      archives.each do |row|
        suggest("open_binary", row, "Select this ASAR target with open_binary, then call inspect_artifact to inventory it before selecting JavaScript sources.")
        suggest("analyze_javascript_application", row, "Analyze the candidate application archive with the static JavaScript workflow.")
      end
      manifests.each do |row|
        directory = dirs[File.dirname(row["path"])]
        suggest("analyze_javascript_application", directory, "Analyze the candidate unpacked application folder with the static JavaScript workflow.") if directory
      end
      candidate("dotnet", by_kind["pe-cli-directory"], "PE optional headers declare nonempty CLI directories; CLR execution and metadata validity remain unverified.", "derived")
      native = by_kind["native-image-header"]
      metadata = by_kind["il2cpp-metadata-header"]
      libs = by_kind["il2cpp-library-convention"] & native
      metadata.each do |row|
        version = row["facts"].find { |fact| fact["kind"] == "il2cpp-metadata-header" }.dig("value", "raw_version")
        if [24, 27, 29, 31, 39].include?(version)
          suggest("inspect_il2cpp_metadata", row, "Inventory this supported-version metadata candidate; complete validity and native binary correspondence remain unverified.", "dependency")
        end
      end
      if metadata.any? && libs.any?
        candidate("unity-il2cpp", metadata + libs, "IL2CPP metadata magic and conventionally named native libraries coexist; metadata validity and build correspondence are unverified.")
        libs.each { |row| suggest("open_binary", row, "Inspect this native IL2CPP candidate; metadata-to-address correspondence remains unknown.", "dependency") }
      end
      candidate("godot", by_kind["godot-pck-header"], "A standalone or trailer-located Godot pack header was observed; pack contents and encryption are unexamined.", "derived")
      by_kind["godot-pck-header"].each do |row|
        suggest("open_binary", row, "Select this Godot pack carrier with open_binary, then call inspect_artifact to inventory its members, including a pack embedded in an executable's trailer; encrypted packs report their members as unavailable.")
      end
      by_kind["unityfs-header"].each { |row| suggest("open_binary", row, "A UnityFS AssetBundle header was observed; member contents and encryption are unexamined.", "dependency") }
      candidate("gamemaker", by_kind["gamemaker-form-header"], "A FORM container begins with a GEN8 chunk; its game resources remain unexamined.", "derived")
      candidate("unreal", by_kind["unreal-container-convention"], "Unreal Content/Paks paths or an IoStore TOC header suggest an Unreal package layout.")
      classify_native(native) if @candidates.empty?
      { "candidates" => @candidates, "components" => components,
        "next_probes" => @probes.partition { |row| row["priority"] == "application" }.flatten(1), "deferred_probes" => [] }
    end

    def classify_native(native)
      executables = native.select do |row|
        format = row["facts"].find { |fact| fact["kind"] == "native-image-header" }.dig("value", "format")
        format == "pe" ? row["path"].match?(/\.exe\z/i) : !row["path"].match?(/\.(?:so(?:\.\d+)*|dylib|dll|bundle|node)\z/i)
      end
      depth = executables.map { |row| row["path"].count("/") }.min
      mains = executables.select { |row| row["path"].count("/") == depth }
      candidate("native", mains, "Native executable headers were observed and no recognised managed, engine or Electron runtime; the UI stack is reported by component markers, and the code is unexamined.")
      mains.each do |row|
        if row["facts"].any? { |f| f["kind"] == "native-image-header" && f.dig("value", "format") == "pe" }
          suggest("inspect_pe_imports", row, "List the DLLs and functions this executable imports; they name its UI, graphics and platform dependencies.")
          suggest("inspect_pe_resources", row, "Inventory the resource tree this executable declares (types, names, languages, ranges and hashes); payloads other than group icons stay opaque.")
        else
          suggest("inspect_binary_hardening", row, "Report this executable's hardening and linkage declarations.")
          suggest("open_binary", row, "Open this native executable for deeper analysis.")
        end
      end
    end
  end
end
