module Rea
  class Shortcut
    NAMES = %w[inspect_windows_shortcut].freeze
    PROVIDER = { "id" => "rea-windows-shortcut", "name" => "REA Windows shortcut parser", "version" => "1" }.freeze
    LIMITS = {
      "max_file_bytes" => [1 << 20, 76, 16 << 20], "max_id_list_items" => [256, 1, 4096],
      "max_extra_data_blocks" => [64, 1, 1024], "max_string_bytes" => [65_536, 1, 1 << 20]
    }.freeze
    LIMITATIONS = [
      "Rows reproduce the selected Shell Link bytes; they do not resolve, open, or execute the link target.",
      "ANSI strings use a byte-preserving Latin1 projection. The original system ANSI code page is unobserved.",
      "Volume serial, NetBIOS machine id, and Tracker droid values are recorded as stored. Host identity is not verified."
    ].freeze
    CLSID = "00021401-0000-0000-C000-000000000046"
    FLAGS = %w[HasLinkTargetIDList HasLinkInfo HasName HasRelativePath HasWorkingDir HasArguments HasIconLocation IsUnicode
      ForceNoLinkInfo HasExpString RunInSeparateProcess - HasDarwinID RunAsUser HasExpIcon NoPidlAlias - RunWithShimLayer
      ForceNoLinkTrack EnableTargetMetadata DisableLinkPathTracking DisableKnownFolderTracking DisableKnownFolderAlias
      AllowLinkToLink UnaliasOnSave PreferEnvironmentPath KeepLocalIDListForUNCTarget].freeze
    ATTRIBUTES = %w[READONLY HIDDEN SYSTEM - DIRECTORY ARCHIVE - NORMAL TEMPORARY SPARSE_FILE REPARSE_POINT
      COMPRESSED OFFLINE NOT_CONTENT_INDEXED ENCRYPTED].freeze
    DRIVES = %w[unknown no_root_dir removable fixed remote cdrom ramdisk].freeze
    FIELDS = { "name" => "NAME_STRING", "relative_path" => "RELATIVE_PATH", "working_dir" => "WORKING_DIR",
      "arguments" => "COMMAND_LINE_ARGUMENTS", "icon_location" => "ICON_LOCATION" }.freeze
    EXTRA = { 1 => "EnvironmentVariable", 2 => "Console", 3 => "Tracker", 4 => "ConsoleFE", 5 => "SpecialFolder",
      6 => "Darwin", 7 => "IconEnvironment", 8 => "Shim", 9 => "PropertyStore", 11 => "KnownFolder",
      12 => "VistaAndAboveIDList" }.transform_values { |key| "#{key}DataBlock" }.freeze
    REQUIRED = { 9 => 1, 12 => 6, 14 => 7, 17 => 8 }.freeze
    FIXED = { 1 => 780, 3 => 88, 4 => 4, 5 => 8, 7 => 780, 11 => 20 }.freeze

    def self.call(name, args)
      limits = LIMITS.to_h do |key, (default, min, max)|
        value = args.fetch(key, default)
        raise Error, "Invalid #{key}." unless value.is_a?(Integer) && value.between?(min, max)
        [key, value]
      end
      path = Rea.path(args.fetch("path"))
      bytes = Rea.read(path, limit: limits["max_file_bytes"])
      result = new(bytes, limits).parse
      sha = Digest::SHA256.hexdigest(bytes)
      result["artifact"] = { "path" => path, "sha256" => sha, "bytes" => bytes.bytesize }
      locations = [{ "kind" => "artifact-path", "path" => path }]
      result.values_at("header", "id_list", "link_info").compact.each do |section|
        offset, size = section.fetch("location").values_at("offset", "bytes")
        locations << { "kind" => "file-offset-range", "start" => offset, "end" => offset + size }
      end
      Evidence.create(Evidence.subject(path, sha, "file"), name, result, provider: PROVIDER, confidence: "observed",
        parameters: limits.merge("path" => path), locations: locations, limitations: LIMITATIONS, caller_input_path: args["path"])
    end

    def initialize(bytes, limits)
      @bytes, @limits = bytes, limits
      @at, @remaining = 76, limits["max_string_bytes"]
      @issues, @unknown = [], {}
    end

    def parse
      unless @bytes.bytesize >= 76 && @bytes.unpack1("V") == 76 && guid(@bytes, 4) == CLSID
        raise Error, "Expected a Windows Shell Link header and CLSID."
      end
      head = header
      ids = id_list if @flags[0] == 1
      info = link_info if @flags[1] == 1 && !@stop
      @unknown[:link] = true if @flags[1] == 1 && !info
      fields = FIELDS.each_with_index.to_h do |(key, label), i|
        [key, @flags[i + 2] == 1 && !@stop ? field(label) : nil]
      end
      @unknown[:relative] = true if @flags[3] == 1 && !fields["relative_path"]
      extra = extras
      observations = observations_for(fields, info, ids, extra["blocks"])
      reason = "#{@issues.size} Shell Link issue(s) affect reported rows; see issues" if @issues.any?
      { "header" => head, "id_list" => ids, "link_info" => info, "string_data" => fields, "extra_data" => extra,
        "observations" => observations, "issues" => @issues, "limitations" => LIMITATIONS,
        "coverage" => { "status" => reason ? "partial" : "complete", "reason" => reason,
          "examined_id_list_items" => ids&.fetch("item_count") || 0, "examined_extra_data_blocks" => extra["blocks"].size,
          "failing_offset" => @issues.first&.fetch("offset") } }
    end

    private

    def location(at, size) = { "offset" => at, "bytes" => size }

    def issue(message, at = @at, code = "malformed_structure", stop: false)
      @issues << { "code" => code, "offset" => at, "message" => message }
      @stop = true if stop
      nil
    end

    def charge(size)
      raise Error, "Exceeded max_string_bytes." if (@remaining -= size).negative?
    end

    def guid(data, at)
      a, b, c, d, e = data.unpack("VvvH4H12", offset: at)
      "%08X-%04X-%04X-%s-%s" % [a, b, c, d.upcase, e.upcase]
    end

    def timestamp(raw, epoch)
      time = Time.at(Rational(raw / 10_000 - epoch, 1000)).utc
      year = time.year > 9999 ? "+%06d" % time.year : time.year.to_s
      year + time.strftime("-%m-%dT%H:%M:%S.%3NZ")
    end

    def filetime(raw)
      { "raw" => raw.to_s, "iso8601" => raw.zero? ? nil : timestamp(raw, 11_644_473_600_000) }
    end

    def bits(raw, labels)
      { "raw" => raw, "decoded" => labels.each_index.filter_map { |i| labels[i] if raw[i] == 1 && labels[i] != "-" } }
    end

    def header
      @flags, attrs, created, access, written, size, icon, show, hot = @bytes.unpack("V2Q<3Vl<Vv", offset: 20)
      key = hot & 255 unless hot.zero?
      name = case key
      when 48..57, 65..90 then key.chr
      when 112..135 then "F#{key - 111}"
      when 144 then "NUMLOCK"
      when 145 then "SCROLL"
      end
      { "location" => location(0, 76), "header_size" => 76, "clsid" => CLSID,
        "link_flags" => bits(@flags, FLAGS), "file_attributes" => bits(attrs, ATTRIBUTES),
        "creation_time" => filetime(created), "access_time" => filetime(access), "write_time" => filetime(written),
        "file_size" => size, "icon_index" => icon, "show_command" => { "raw" => show,
          "decoded" => { 3 => "maximized", 7 => "minimized" }.fetch(show, "normal") },
        "hotkey" => { "raw" => hot, "modifiers" => bits(hot >> 8, %w[shift control alt])["decoded"],
          "virtual_key" => key, "virtual_key_name" => name } }
    end

    def decode(bytes, wide)
      bytes.force_encoding(wide ? "UTF-16LE" : "ISO-8859-1").encode("UTF-8", invalid: :replace)
    end

    def terminator(bytes, wide)
      return bytes.index("\0") unless wide
      at = 0
      while (at = bytes.index("\0\0", at))
        return at if at.even?
        at += 1
      end
      nil
    end

    def text(bytes, wide = false)
      ending = terminator(bytes, wide) || (wide ? bytes.bytesize & ~1 : bytes.bytesize)
      decode(bytes.byteslice(0, ending), wide)
    end

    def field(label)
      wide = @flags[7] == 1
      count = @bytes.unpack1("v", offset: @at)
      return issue("#{label} CountCharacters is truncated", @at, "truncated", stop: true) unless count
      size = count * (wide ? 2 : 1)
      if @at + size + 2 > @bytes.bytesize
        code = wide && (@bytes.bytesize - @at).odd? ? "odd_unicode_length" : "truncated"
        return issue("#{label} string bytes are truncated", @at, code, stop: true)
      end
      if label != "COMMAND_LINE_ARGUMENTS" && count > 260
        issue("#{label} declares #{count} characters, above the 260-character StringData limit")
      end
      charge(size)
      start = @at
      @at += size + 2
      { "encoding" => wide ? "unicode" : "ansi", "count_characters" => count, "byte_length" => size,
        "location" => location(start, size + 2), "value" => decode(@bytes.byteslice(start + 2, size), wide) }
    end

    def id_list
      size = @bytes.unpack1("v", offset: @at)
      return issue("LinkTargetIDList size is truncated", @at, "truncated", stop: true) unless size
      start, at = @at, @at + 2
      stop = at + size
      return issue("LinkTargetIDList overruns the file", start, "truncated", stop: true) if stop > @bytes.bytesize
      items = []
      loop do
        if at + 2 > stop
          issue("LinkTargetIDList has no TerminalID inside its declared size", at)
          break
        end
        count = @bytes.unpack1("v", offset: at)
        if count.zero?
          issue("Bytes follow TerminalID inside the declared LinkTargetIDList", at + 2) if at + 2 < stop
          break
        end
        if count < 2 || at + count > stop
          issue("ItemID size overruns the IDList", at)
          break
        end
        raise Error, "Exceeded max_id_list_items." if items.size >= @limits["max_id_list_items"]
        items << item(@bytes.byteslice(at + 2, count - 2), at)
        at += count
      end
      @at = stop
      { "location" => location(start, size + 2), "byte_size" => size, "item_count" => items.size, "items" => items }
    end

    def item(data, at)
      tag = data.getbyte(0) || 0
      row = { "type_byte" => tag, "size" => data.bytesize + 2, "offset" => at }
      if tag == 31 && data.bytesize >= 18
        return row.merge("kind" => "root_folder", "sort_index" => data.getbyte(1), "folder_id" => guid(data, 2))
      elsif tag == 47 && data.bytesize >= 2
        name = text(data.byteslice(1..))
        return row.merge("kind" => "volume", "name" => name) unless name.empty?
      elsif tag & 0x70 == 0x30 && data.bytesize >= 14
        name = text(data.byteslice(12..), tag[2] == 1)
        unless name.empty? || name.match?(/[\x01-\x1f]/)
          return row.merge("kind" => "file_entry", "entry_class" => tag.odd? ? "directory" : "file",
            "short_name" => name, "file_size" => data.unpack1("V", offset: 2))
        end
      end
      row.merge("kind" => "raw", "sha256" => Digest::SHA256.hexdigest(data))
    end

    def link_info
      return issue("LinkInfo is truncated", @at, "truncated", stop: true) if @at + 8 > @bytes.bytesize
      size, header = @bytes.unpack("V2", offset: @at)
      if size < 28 || @at + size > @bytes.bytesize
        return issue("LinkInfo size overruns the file", @at, "block_size_overrun", stop: true)
      end
      if header > size || (header != 28 && header < 36)
        issue("LinkInfoHeaderSize #{header} must be 0x1C or at least 0x24 and fit within LinkInfoSize (#{size})", @at + 4)
      end
      block = @bytes.byteslice(@at, size)
      flags, volume, _, network = block.unpack("V4", offset: 8)
      local, share = flags[0] == 1, flags[1] == 1
      wide = header >= 36 && size >= 36
      @unknown[:link] = true if header >= 36 && !wide
      info = { "header_size" => header, "location" => location(@at, size),
        "flags" => { "raw" => flags, "volume_id_and_local_base_path" => local,
          "common_network_relative_link_and_path_suffix" => share },
        "volume" => local ? volume_info(block, volume) : nil }
      minimum = [header, 28].max
      paths = pair(block, @at, 16, wide ? 28 : nil, minimum, :local) if local
      info["local_base_path"], info["local_base_path_unicode"] = paths
      info["common_network_relative_link"] = share ? network_info(block, network) : nil
      @unknown[:network] = true if share && network.positive? && !info["common_network_relative_link"]
      info["common_path_suffix"], info["common_path_suffix_unicode"] = pair(block, @at, 24, wide ? 32 : nil, minimum, :suffix)
      @at += size
      info
    end

    def read_at(data, base, field, minimum, wide = false)
      return unless field
      offset = data.unpack1("V", offset: field)
      return if offset.zero?
      label = wide ? "Unicode" : "ANSI"
      unless offset.between?(minimum, data.bytesize - 1)
        return issue("#{label} string offset is outside the data area", base + field)
      end
      bytes = data.byteslice(offset..)
      size = terminator(bytes, wide)
      unless size
        code = wide && bytes.bytesize.odd? ? "odd_unicode_length" : "malformed_structure"
        return issue("#{label} string has no NUL terminator inside its structure", base + offset, code)
      end
      charge(size)
      decode(bytes.byteslice(0, size), wide)
    end

    def pair(data, base, first, second, minimum, key)
      ansi = read_at(data, base, first, minimum)
      wide = read_at(data, base, second, minimum, true)
      if !wide && ((second && data.unpack1("V", offset: second).positive?) || (!ansi && data.unpack1("V", offset: first).positive?))
        @unknown[key] = true
      end
      [ansi, wide]
    end

    def subblock(info, offset, label, field, minimum)
      return if offset.zero?
      if offset + minimum > info.bytesize
        return issue("#{label} is truncated", @at + (offset < info.bytesize ? offset : field), "truncated")
      end
      size = info.unpack1("V", offset: offset)
      unless size.between?(minimum, info.bytesize - offset)
        return issue("#{label} size overruns LinkInfo", @at + offset, "block_size_overrun")
      end
      info.byteslice(offset, size)
    end

    def volume_info(info, offset)
      data = subblock(info, offset, "VolumeID", 12, 16)
      return unless data
      base = @at + offset
      drive, serial, label = data.unpack("V3", offset: 4)
      wide = label == 20
      issue("VolumeID ends before VolumeLabelOffsetUnicode", base + 16, "truncated") if wide && data.bytesize < 20
      { "drive_type" => { "raw" => drive, "name" => DRIVES[drive] }, "serial" => "%08X" % serial,
        "label" => wide ? nil : read_at(data, base, 12, 16),
        "label_unicode" => wide && data.bytesize >= 20 ? read_at(data, base, 16, 20, true) : nil }
    end

    def network_info(info, offset)
      data = subblock(info, offset, "CommonNetworkRelativeLink", 20, 20)
      return unless data
      base = @at + offset
      flags, net = data.unpack("V2", offset: 4)
      wide = net > 20 && data.bytesize >= 28
      if net > 20 && !wide
        issue("CommonNetworkRelativeLink ends before its declared Unicode offsets", base + 20, "truncated")
        @unknown[:network] = true
      end
      minimum = wide ? 28 : 20
      name, unicode = pair(data, base, 8, wide ? 20 : nil, minimum, :network)
      { "net_name" => name, "net_name_unicode" => unicode,
        "device_name" => flags[0] == 1 ? read_at(data, base, 12, minimum) : nil,
        "device_name_unicode" => flags[0] == 1 && wide ? read_at(data, base, 24, minimum, true) : nil,
        "network_provider_type" => flags[1] == 1 ? data.unpack1("V", offset: 16) : nil }
    end

    def extras
      blocks = []
      terminal = nil
      while !@stop && @at < @bytes.bytesize
        size, signature = @bytes.unpack("V2", offset: @at)
        if !size
          issue("ExtraData is truncated before a block size", @at, "truncated")
          break
        elsif size < 4
          terminal = @at
          @at += 4
          break
        elsif size < 8
          issue("ExtraData block size #{size} is below 8 bytes")
          break
        elsif @at + size > @bytes.bytesize
          @unknown[:environment] = true if signature == 0xa0000001
          issue("ExtraData block overruns the file", @at, "block_size_overrun")
          break
        end
        raise Error, "Exceeded max_extra_data_blocks." if blocks.size >= @limits["max_extra_data_blocks"]
        type = signature - 0xa0000000
        blocks << { "offset" => @at, "size" => size, "signature" => signature, "signature_name" => EXTRA[type],
          "decoded" => extra(type, @bytes.byteslice(@at + 8, size - 8)) }
        @at += size
      end
      missing = REQUIRED.select do |flag, type|
        @flags[flag] == 1 && blocks.none? { |b| b["signature"] == 0xa0000000 + type }
      end
      if terminal
        if @at < @bytes.bytesize
          issue("#{@bytes.bytesize - @at} byte(s) follow the ExtraData TerminalBlock and are not part of the Shell Link")
        end
        missing.each { |flag, type| issue("#{FLAGS[flag]} is set and #{EXTRA[type]} is absent", terminal, "missing_extra_data_block") }
      else
        @unknown[:environment] = true if missing.value?(1)
        issue("ExtraData TerminalBlock is absent", @at, "truncated") if blocks.any? || (missing.any? && @issues.empty?)
      end
      { "blocks" => blocks, "terminal_offset" => terminal }
    end

    def extra(type, data)
      size = data.bytesize
      expected = FIXED[type]
      if expected && size != expected
        @unknown[:environment] = true if type == 1
        issue("#{EXTRA[type]} requires a #{expected + 8}-byte block, got #{size + 8} bytes",
          @at, size < expected ? "truncated" : "malformed_structure")
      else
        case type
        when 1, 7
          ansi, unicode = text(data.byteslice(0, 260)), text(data.byteslice(260, 520), true)
          charge(ansi.length + unicode.encode("UTF-16LE").bytesize)
          return { "kind" => type == 1 ? "environment_variable" : "icon_environment", "target_ansi" => ansi, "target_unicode" => unicode }
        when 3
          length, version = data.unpack("V2")
          return tracker(data) if length == 88 && version.zero?
          issue("TrackerDataBlock header is unsupported (Length 0x#{length.to_s(16)}, Version #{version})")
        when 4
          return { "kind" => "console_fe", "code_page" => data.unpack1("V") }
        when 5
          return { "kind" => "special_folder", "folder_id" => data.unpack1("V"), "item_offset" => data.unpack1("@4V") }
        when 11
          return { "kind" => "known_folder", "folder_id" => guid(data, 0), "item_offset" => data.unpack1("@16V") }
        when 8, 9
          minimum = type == 8 ? 128 : 4
          issue("#{EXTRA[type]} payload is shorter than #{minimum} bytes") if size < minimum
        end
      end
      { "kind" => type == 9 && size >= 4 ? "property_store" : "raw", "bytes" => size, "sha256" => Digest::SHA256.hexdigest(data) }
    end

    def tracker(data)
      machine = text(data.byteslice(8, 16))
      charge(machine.length)
      result = { "kind" => "tracker", "machine_id" => machine }
      { "droid" => [24, 40], "birth_droid" => [56, 72] }.each do |name, positions|
        result[name] = positions.map { |at| guid(data, at) }
        result["#{name}_uuid_v1"] = positions.map do |at|
          low, mid, high, variant = data.unpack("VvvC", offset: at)
          next unless high >> 12 == 1 && variant >> 6 == 2
          raw = ((high & 0xfff) << 48) | (mid << 32) | low
          { "evidence_kind" => "derived", "version" => 1, "mac" => data.byteslice(at + 10, 6).unpack1("H*").scan(/../).join(":"),
            "timestamp_iso8601" => timestamp(raw, 12_219_292_800_000), "timestamp_100ns" => raw.to_s }
        end
      end
      result
    end

    # Compare spelling only. No environment expansion, filesystem checks or shell resolution.
    def observations_for(fields, info, ids, blocks)
      targets = info ? info_targets(info) : []
      relative = fields["relative_path"]
      if relative
        path = relative["value"]
        mode = case path
        when /\A[A-Za-z]:\\/ then :win32
        when %r{\A(?:[A-Za-z]:|//)} then :ambiguous
        when /\A[A-Za-z][A-Za-z0-9+.-]*:/ then :literal
        else :win32
        end
        targets << [path, relative["encoding"] == "ansi", mode]
      end
      entry = ids&.fetch("items")&.reverse_each&.find { |item| item["kind"] == "file_entry" }
      targets << [entry["short_name"], entry["type_byte"][2].zero?, :literal] if entry
      blocks.each do |row|
        data = row["decoded"]
        next unless data["kind"] == "environment_variable"
        ansi = data["target_unicode"].empty?
        path = data[ansi ? "target_ansi" : "target_unicode"]
        targets << [path, ansi] unless path.empty?
      end
      count = @flags[5] == 1 ? fields.dig("arguments", "count_characters") : 0
      ext = extension(*targets.first) if targets.any? && @unknown.empty?
      different = icon_difference(fields["icon_location"], targets)
      different = nil if different && @unknown.any?
      [
        ["arguments_present", "value", count&.positive?], ["argument_length", "characters", count],
        ["target_extension", "extension", ext], ["show_command_minimized", "value", @bytes.unpack1("@60V") == 7],
        ["icon_location_differs_from_target", "value", different]
      ].map { |kind, key, value| { "kind" => kind, "evidence_kind" => "derived", key => value } }
    end

    def info_targets(info)
      return [] if @unknown[:suffix]
      suffix = info["common_path_suffix_unicode"] || info["common_path_suffix"]
      targets = []
      net = info["common_network_relative_link"]
      [[info, "local_base_path", :local], [net, "net_name", :network]].each do |source, key, type|
        next if !source || @unknown[type]
        wide = source["#{key}_unicode"]
        path = wide || source[key]
        next unless path && (!path.empty? || !suffix.to_s.empty? || type == :network)
        ansi = wide.nil?
        if suffix && !suffix.empty?
          uncertain = (ansi && !path.ascii_only?) || (!info["common_path_suffix_unicode"] && !suffix.ascii_only?)
          path = path.delete_suffix("\\") + "\\" + suffix.delete_prefix("\\")
          ansi = info["common_path_suffix_unicode"].nil?
        end
        targets << [path, ansi, :win32, uncertain]
      end
      targets
    end

    def variable?(path) = path.match?(%r{%[^%\\/]+%})
    def full?(path) = path.match?(%r{\A(?:[a-zA-Z]:[\\/]|[\\/]{2})})

    def extension(path, ansi, mode = :win32, _uncertain = nil)
      if mode == :ambiguous
        literal = extension(path, ansi, :literal)
        return literal if extension(path, ansi) == literal
        return
      end
      normalized = path.tr("/", "\\")
      name = normalized.sub(/\A[a-zA-Z]:/, "").rpartition("\\").last
      if mode == :win32 && !normalized.match?(/\A\\\\[?.]\\/)
        if !variable?(normalized) || normalized.match?(/\A[a-zA-Z]:\\/)
          last = name.bytesize
          last -= 1 while last.positive? && [46, 32].include?(name.getbyte(last - 1))
          name = name.byteslice(0, last) if last.positive?
        end
        return if variable?(path) && name.end_with?(" ")
      end
      head, _, tail = name.rpartition(".")
      return if head.empty? || tail.empty? || (ansi && !tail.ascii_only?)
      ".#{tail.downcase}"
    end

    def normalize(path)
      folded = path.downcase.tr("/", "\\")
      return folded if folded.start_with?("\\\\?\\", "\\\\.\\")
      unc = folded.start_with?("\\\\")
      parts = folded.split("\\").reject(&:empty?)
      root = parts.shift(unc ? 2 : 1)
      stack = []
      parts.each do |piece|
        next if piece == "."
        piece == ".." ? stack.pop : stack << piece
      end
      (unc ? "\\\\" : "") + (root + stack).join("\\")
    end

    def icon_difference(icon, targets)
      return unless icon && full?(icon["value"]) && !variable?(icon["value"])
      image = icon["value"]
      comparisons = []
      targets.each do |path, ansi, _, uncertain|
        next unless uncertain || full?(path)
        if uncertain || variable?(path)
          comparisons << nil
        elsif (ansi && !path.ascii_only?) || (icon["encoding"] == "ansi" && !image.ascii_only?)
          mixed = (!ansi && !path.ascii_only?) || (icon["encoding"] != "ansi" && !image.ascii_only?)
          prefix, _, file = path.tr("/", "\\").rpartition("\\")
          other, _, name = image.tr("/", "\\").rpartition("\\")
          if mixed
            comparisons << nil
          elsif path == image
            return false
          elsif prefix == other && file.ascii_only? && name.ascii_only? && !["", ".", ".."].include?(file) && !["", ".", ".."].include?(name)
            comparisons << !file.casecmp?(name)
          else
            comparisons << nil
          end
        else
          comparisons << (normalize(path) != normalize(image))
        end
      end
      return false if comparisons.include?(false)
      true if comparisons.any? && !comparisons.include?(nil)
    end
  end
end
