module Rea
  # Go 1.18+ records carry two length-prefixed fields in a mapped data section.
  # Only metadata named by the record is decoded. Embedded paths are inert text.
  class GoBuild
    NAMES = %w[inspect_go_binary].freeze
    PROVIDER = { "id" => "go-build-info", "name" => "REA Go build-information reader", "version" => "1" }.freeze
    DEFAULTS = { "max_input_bytes" => 2 << 30, "max_header_search_bytes" => 256 << 20,
      "max_build_info_bytes" => 1 << 20, "max_report_bytes" => 8 << 20, "max_structure_bytes" => 16 << 20 }.freeze
    MAGIC = "\xff Go buildinf:".b.freeze
    START = ["3077af0c9274080241e1c107e6d618e6"].pack("H*").freeze
    FINISH = ["f932433186182072008242104116d8f2"].pack("H*").freeze
    GO_CPU = { "x86" => "386", "x86_64" => "amd64", "powerpc" => "ppc" }.freeze

    def self.call(name, args)
      new(args).report(name)
    end

    def initialize(args)
      @caller = args["path"]
      @path = Rea.path(@caller)
      @params = args.merge("path" => @path)
      unless (args.keys - DEFAULTS.keys - %w[path architecture]).empty?
        raise Error, "Only embedded Go build metadata is supported."
      end
      @limits = DEFAULTS.merge(args.slice(*DEFAULTS.keys))
      @limits.each do |key, value|
        raise Error, "Invalid #{key}." unless value.is_a?(Integer) && value.between?(1, 2**53 - 1)
      end
      @structure = @limits["max_structure_bytes"]
      raise Error, "Invalid max_structure_bytes." unless @structure.between?(64, 512 << 20)
      @bytes = Rea.read(@path, limit: [@limits["max_input_bytes"], 128 << 20].min)
      @header = Native.header(@bytes)
      raise Error, "Choose a supported ELF, PE or Mach-O file." unless @header
      @format = @header["format"]
      if @params["architecture"] && @format != "mach-o-universal"
        raise Error, "Architecture selection requires a universal Mach-O."
      end
      @search = [@limits["max_header_search_bytes"], 256 << 20].min
      @remaining = [@limits["max_build_info_bytes"], 4 << 20].min
    end

    def report(name)
      areas = case @format
      when "elf" then elf
      when "pe" then pe
      else macho
      end
      info = areas.uniq.lazy.map { |area| find_record(*area) }.find(&:itself)
      sha = Digest::SHA256.hexdigest(@bytes)
      arch = @header["name"] || @header["architecture"]
      raise Error, "Unsupported processor architecture." unless arch
      artifact = { "path" => @path, "file_name" => File.basename(@path), "sha256" => sha, "bytes" => @bytes.size }
      result = { "artifact" => artifact, "format" => @format.start_with?("mach-o") ? "macho" : @format,
        "architecture" => GO_CPU.fetch(arch, arch), "bits" => @header["bits"], "byte_order" => @header["byte_order"] }
      result["selected_slice"] = @selection if @selection
      result.merge!("build_info" => info, "limitations" => limitations(info))
      raise Error, "Go report exceeds max_report_bytes." if JSON.generate(result).bytesize > @limits["max_report_bytes"]
      locations = [{ "kind" => "artifact-path", "path" => @path }]
      if info
        offset = info["header_offset"]
        locations << { "kind" => "file-offset-range", "start" => offset, "end" => offset + 32 }
      end
      Evidence.create(Evidence.subject(@path, sha, @format, arch), name, result, parameters: @params, provider: PROVIDER,
        locations: locations, confidence: "observed", limitations: result["limitations"], caller_input_path: @caller)
    end

    private

    def check_table(start, count, stride, minimum)
      return if count.zero?
      unless start.positive? && stride >= minimum && stride * count <= @structure && start + stride * count <= @bytes.size
        raise Error, "Truncated or oversized native table."
      end
    end

    # Each search area gives a file offset, byte length, mapped address and the
    # furthest byte at which the inline record may end in the same mapping.
    def elf
      raise Error, "Unsupported ELF type." unless [2, 3].include?(@header["file_type"]) && @bytes.getbyte(6) == 1
      large = @header["bits"] == 64
      half, int, word = @header["byte_order"] == "little" ? %w[v V Q<] : %w[n N Q>]
      word = int unless large
      ph, sh = @bytes.unpack("#{word}2", offset: large ? 32 : 28)
      ps, pn, ss, sn, names = @bytes.unpack("#{half}5", offset: large ? 54 : 42)
      check_table(ph, pn, ps, large ? 56 : 32)
      check_table(sh, sn, ss, large ? 64 : 40)
      raise Error, "Unsupported extended ELF numbering." if sn.zero? && sh.positive?
      segments = pn.times.filter_map do |i|
        at = ph + i * ps
        next unless @bytes.unpack1(int, offset: at) == 1
        flags = @bytes.unpack1(int, offset: at + (large ? 4 : 24))
        off, address, _, size = @bytes.unpack("#{word}4", offset: at + (large ? 8 : 4))
        raise Error, "ELF load range exceeds the file." if off + size > @bytes.size
        [off, size, address, off + size, flags]
      end
      unless names.zero?
        raise Error, "Invalid ELF section names." unless names < sn
        section = ->(i) { @bytes.unpack("#{int}2#{word}4", offset: sh + i * ss) }
        _, type, flags, _, base, length = section.call(names)
        raise Error, "Invalid ELF section names." unless type == 3 && flags.nobits?(0x800) && base + length <= @bytes.size
        label = ".go.buildinfo\0"
        match = nil
        sn.times do |i|
          index, kind, bits, address, off, size = section.call(i)
          next unless index + label.size <= length && @bytes.byteslice(base + index, label.size) == label
          raise Error, "Ambiguous or unsupported Go build-info section." if match || kind != 1 || bits.anybits?(0x800)
          mapped = segments.select { |pos, _, va, limit| pos <= off && off + size <= limit && address - va == off - pos }
          raise Error, "Invalid ELF build-info mapping." unless mapped.one?
          match = [off, size, address, mapped.first[3]]
        end
        return [match] if match
      end
      segments.filter_map { |area| area.first(4) if (area.last & 3) == 2 }
    end

    def pe
      Pe.new(@bytes, @header)
      optional = @bytes.unpack1("@60V") + 24
      start = optional + @bytes.unpack1("v", offset: optional - 4)
      wide = @bytes.unpack1("v", offset: optional) == 0x20b
      @header.merge!("bits" => wide ? 64 : 32, "byte_order" => "little")
      base = @bytes.unpack1(wide ? "Q<" : "V", offset: optional + (wide ? 24 : 28))
      check_table(start, @header["sections"], 40, 40)
      @header["sections"].times do |i|
        at = start + i * 40
        rva, size, off = @bytes.unpack("V3", offset: at + 12)
        flags = @bytes.unpack1("V", offset: at + 36)
        next if rva.zero? || size.zero? || (flags & ~0x00600000) != 0xc0000040
        raise Error, "Invalid PE data section." if off + size > @bytes.size
        return [[off, size, base + rva, off + size]]
      end
      []
    end

    def macho
      image = Darwin::Image.new(@bytes, architecture: @params["architecture"])
      @header = image.selected
      origin = @header["offset"]
      if image.universal?
        raise Error, "Select a Mach-O slice with architecture." unless @params["architecture"]
        count = 8 + image.slices.size * (@bytes.unpack1("N") == 0xcafebabe ? 20 : 32)
        @selection = { "kind" => "macho-selected-image-v1", "container" => "fat", "offset" => origin,
          "byte_length" => @header["size"], "cpu_type" => @header["machine"], "cpu_subtype" => @header["subtype"],
          "container_table_sha256" => Digest::SHA256.hexdigest(@bytes.byteslice(0, count)) }
      end
      raise Error, "Mach-O commands exceed max_structure_bytes." if @header["command_bytes"] > @structure
      match = fallback = nil
      Darwin::MachO.new(image).layout.first.each do |segment|
        off, size = segment.values_at("file_offset", "file_size")
        address = segment["vm_address"].hex
        if address.positive? && %w[initial_permissions maximum_permissions].all? { |key| segment.dig(key, "raw") == "3" }
          fallback ||= [origin + off, size, address, origin + off + size]
        end
        segment.dig("sections", "items").each do |item|
          next unless item["name"] == "__go_buildinfo"
          at, length = item.values_at("file_offset", "size")
          va = item["address"].hex
          if match || at < off || at + length > off + size || va - address != at - off || [1, 12, 18].include?(item["flags"].first.hex & 255)
            raise Error, "Ambiguous or invalid Mach-O build-info mapping."
          end
          match = [origin + at, length, va, origin + off + size]
        end
      end
      [match || fallback].compact
    end

    def find_record(off, size, address, limit)
      raise Error, "Go build-info search exceeds max_header_search_bytes." if (@search -= size).negative?
      bytes = @bytes.byteslice(off, size)
      cursor = 0
      while (index = bytes.index(MAGIC, cursor))
        cursor = index + MAGIC.size
        next unless ((address + index) % 16).zero?
        raise Error, "Truncated Go build-info header." if index + 32 > size
        flags = bytes.getbyte(index + 15)
        raise Error, "Expected an inline Go build-info header." unless [2, 3].include?(flags)
        return decode(off + index, limit)
      end
      nil
    end

    def field(offset, limit)
      length = 0
      10.times do |i|
        raise Error, "Truncated Go build-info varint." if offset >= limit
        value = @bytes.getbyte(offset)
        offset += 1
        length |= (value & 127) << (7 * i)
        next if value >= 128
        raise Error, "Go metadata exceeds max_build_info_bytes." if (@remaining -= length).negative?
        raise Error, "Truncated Go metadata." if offset + length > limit
        return [@bytes.byteslice(offset, length), { "offset" => offset, "bytes" => length }, offset + length]
      end
      raise Error, "Invalid Go build-info varint."
    end

    def utf8(bytes)
      text = bytes.dup.force_encoding("UTF-8")
      text if text.valid_encoding?
    end

    def decode(header, limit)
      version, version_location, offset = field(header + 32, limit)
      raise Error, "Empty Go compiler version." if version.empty?
      mod, location = field(offset, limit)
      unless mod.empty? || (mod.size >= 33 && mod.start_with?(START) && mod.end_with?("\n".b + FINISH))
        raise Error, "Invalid Go module framing."
      end
      body = mod.empty? ? mod : mod.byteslice(16...-16)
      { "header_offset" => header, "encoding" => "inline", "go_version" => utf8(version), "go_version_bytes_base64" => [version].pack("m0"),
        "module_text" => utf8(body), "module_bytes_base64" => [mod].pack("m0"), "version_location" => version_location,
        "module_location" => location, "module" => parse_module(body) }
    end

    def setting(input)
      fields = /\A("[^"\\]*(?:\\.[^"\\]*)*"|`[^`]*`|[^=\s"`]+)=("[^"\\]*(?:\\.[^"\\]*)*"|`[^`]*`|[^\s"`]*)\z/.match(input)
      return unless fields
      key, value = fields.captures.map do |part|
        if part.start_with?('"') then JSON.parse(part)
        elsif part.start_with?("`") then part[1...-1].delete("\r")
        else part
        end
      end
      { "key" => key, "value" => value }
    rescue JSON::ParserError
      nil
    end

    def parse_module(body)
      result = { "path" => nil, "main" => nil, "dependencies" => [], "settings" => [], "unparsed_lines" => [],
        "unparsed_line_bytes_base64" => [], "complete" => true }
      last = nil
      body.each_line.with_index do |raw, index|
        raise Error, "Too many Go metadata records." if index >= 65_536
        raw = raw.delete_suffix("\n")
        next if raw.empty?
        line = utf8(raw)
        unless line
          last = nil if raw.start_with?("mod\t", "dep\t", "=>\t")
          result["unparsed_line_bytes_base64"] << [raw].pack("m0")
          next
        end
        kind, value = line.split("\t", 2)
        case value && kind
        when "path"
          unless result["path"]
            result["path"] = value
            next
          end
        when "mod", "dep", "=>"
          fields = value.split("\t", 4)
          previous = last
          last = nil
          if fields.length.between?(2, 3)
            item = { "path" => fields[0], "version" => fields[1], "sum" => fields[2] }
            if kind == "=>" && fields.length == 3 && previous
              previous["replacement"] = item
              next
            elsif kind == "dep" || (kind == "mod" && !result["main"])
              item["replacement"] = nil
              if kind == "dep"
                result["dependencies"] << item
              else
                result["main"] = item
              end
              last = item
              next
            end
          end
        when "build"
          if (entry = setting(value))
            result["settings"] << entry
            next
          end
        end
        result["unparsed_lines"] << line
      end
      result["complete"] = result["unparsed_lines"].empty? && result["unparsed_line_bytes_base64"].empty?
      result
    end

    def limitations(info)
      input, search, build, report = @limits.values_at("max_input_bytes", "max_header_search_bytes", "max_build_info_bytes", "max_report_bytes")
      rows = [
        "Embedded build metadata is observed file content, not proof of compiler identity, dependency authenticity or runtime behavior.",
        "Only Go build information is inspected; function names, source mappings, type metadata and decompiled code are not recovered.",
        "Resource guards use max_input_bytes=#{input}, max_header_search_bytes=#{search}, max_build_info_bytes=#{build} and max_report_bytes=#{report}; increase the named per-call budget for the next inspection when needed. Native structural table decoding uses max_structure_bytes=#{@structure}. These are not operating-system memory or CPU limits."
      ]
      unless info
        rows << "No recognized Go build-info record was found in the inspected image; absent metadata does not establish that the binary is not Go."
        return rows
      end
      if info["go_version"].nil? || info["module_text"].nil?
        rows << "Some embedded Go strings contain non-UTF8 bytes; undecodable text is null and exact source bytes are preserved as base64."
      end
      unless info.dig("module", "main")
        rows << "Dependency coverage is unknown because no main-module record was decoded from the embedded module information, as in GOPATH-mode builds. Decoded dependency records remain visible; an empty list does not establish the absence of dependencies."
      end
      unless info.dig("module", "complete")
        rows << "Some embedded module-text records could not be parsed completely; their original lines are preserved and additional metadata remains unknown."
      end
      rows
    end
  end
end
