module Rea
  module Darwin
    class MachO
      COMMANDS = {
        1 => "LC_SEGMENT", 2 => "LC_SYMTAB", 11 => "LC_DYSYMTAB", 12 => "LC_LOAD_DYLIB", 13 => "LC_ID_DYLIB",
        14 => "LC_LOAD_DYLINKER", 0x80000018 => "LC_LOAD_WEAK_DYLIB", 25 => "LC_SEGMENT_64", 27 => "LC_UUID",
        0x8000001c => "LC_RPATH", 29 => "LC_CODE_SIGNATURE", 0x8000001f => "LC_REEXPORT_DYLIB",
        33 => "LC_ENCRYPTION_INFO", 0x80000022 => "LC_DYLD_INFO_ONLY", 0x80000023 => "LC_LOAD_UPWARD_DYLIB",
        36 => "LC_VERSION_MIN_MACOSX", 37 => "LC_VERSION_MIN_IPHONEOS", 38 => "LC_FUNCTION_STARTS",
        0x80000028 => "LC_MAIN", 41 => "LC_DATA_IN_CODE", 42 => "LC_SOURCE_VERSION", 44 => "LC_ENCRYPTION_INFO_64",
        50 => "LC_BUILD_VERSION", 0x80000033 => "LC_DYLD_EXPORTS_TRIE", 0x80000034 => "LC_DYLD_CHAINED_FIXUPS"
      }.freeze
      PLATFORMS = %w[UNKNOWN MACOS IOS TVOS WATCHOS BRIDGEOS MACCATALYST IOSSIMULATOR TVOSSIMULATOR WATCHOSSIMULATOR DRIVERKIT XROS XROSSIMULATOR].freeze
      TOOLS = %w[UNKNOWN CLANG SWIFT LD LLD].freeze
      SYMBOL_LIMIT = "Only external names in the static symbol table were read. Stripped names and dynamic binding metadata may be absent."
      attr_reader :locations

      def initialize(image)
        @image = image
        @selected = image.selected
        @locations = image.locations
        @commands, @segments, @dependencies, @builds, @entrypoints = [], [], [], [], []
        @imports, @exports, @limits = [], [], []
        @sections = 0
      end

      def read
        encryption = @image.slices.map { |slice| read_commands(slice) }
        read_symbols if @symtab
        { "format" => @image.format, "endian" => @selected["byte_order"], "word_size" => @selected["bits"],
          "selected_architecture" => { "name" => @selected["name"], "container_file_offset" => @selected["offset"] },
          "file_type" => @selected["file_type"].to_s, "flags" => [format("0x%08x", @selected["flags"])],
          "uuid" => @uuid, "architectures" => @image.architectures, "build_metadata" => Darwin.coverage(@builds),
          "load_commands" => Darwin.coverage(@commands), "dependencies" => Darwin.coverage(@dependencies),
          "entrypoints" => Darwin.coverage(@entrypoints), "segments" => Darwin.coverage(@segments),
          "imports" => Darwin.coverage(@imports, SYMBOL_LIMIT), "exports" => Darwin.coverage(@exports, SYMBOL_LIMIT),
          "encryption" => Darwin.coverage(encryption), "provenance" => [], "limitations" => @limits.uniq << SYMBOL_LIMIT }
      end

      def layout
        read_commands(@selected)
        [@segments, @commands]
      end

      private

      def read_commands(slice)
        @order = slice["byte_order"] == "little" ? "V" : "N"
        @long = @order == "V" ? "Q<" : "Q>"
        offset = slice["header_bytes"]
        last = offset + slice["command_bytes"]
        raise Error, "Load commands exceed 16 MiB." if slice["command_bytes"] > 16 << 20
        encryption = []
        slice["load_commands"].times do |index|
          raise Error, "Truncated Mach-O command." if offset + 8 > last
          at = slice["offset"] + offset
          code, size = @image.bytes.unpack("@#{at}#{@order}2")
          raise Error, "Invalid Mach-O command size." if size < 8 || size % 4 != 0 || offset + size > last
          @chunk = @image.bytes.byteslice(at, size)
          kind = COMMANDS.fetch(code) { "LC_#{hex(code)}" }
          fields = { "cmd" => kind, "cmdsize" => size }
          if [33, 44].include?(code)
            off, length, id, pad = numbers(8, code == 44 ? 4 : 3)
            raise Error, "Invalid encryption range." if off + length > slice["size"]
            fields.merge!("cryptoff" => off, "cryptsize" => length, "cryptid" => id, "pad" => pad)
            encryption << fields.except("cmd").merge("index" => index, "kind" => kind)
          elsif slice.equal?(@selected)
            fields.merge!(decode(kind, code, offset))
          end
          @commands << { "index" => index, "kind" => kind, "fields" => fields } if slice.equal?(@selected)
          offset += size
        end
        raise Error, "Inconsistent Mach-O command table." unless offset == last
        raise Error, "Duplicate encryption records." if encryption.size > 1
        status = if encryption.empty? then "absent"
        elsif encryption.first["cryptid"].zero? then "not-encrypted"
        else "encrypted"
        end
        { "architecture" => slice["name"], "cpu_type" => slice["machine"], "cpu_subtype" => slice["subtype"],
          "container_file_offset" => slice["offset"], "size" => slice["size"], "status" => status,
          "malformed_kind" => nil, "reason" => nil, "commands" => encryption, "range" => nil }
      end

      def decode(kind, code, offset)
        case kind
        when "LC_SEGMENT", "LC_SEGMENT_64" then segment(kind.end_with?("64"))
        when "LC_UUID"
          ensure_bytes(24)
          @uuid = @chunk.byteslice(8, 16).unpack("H8H4H4H4H12").join("-").upcase
          { "uuid" => @uuid }
        when "LC_BUILD_VERSION" then build
        when "LC_MAIN"
          ensure_bytes(24)
          entry, stack = @chunk.unpack("@8#{@long}2")
          raise Error, "Entry offset outside Mach-O slice." if entry >= @selected["size"]
          @entrypoints << { "file_offset" => entry }
          { "entryoff" => entry, "stacksize" => stack }
        when "LC_SYMTAB"
          @symtab = %w[symoff nsyms stroff strsize].zip(numbers(8, 4)).to_h
        when "LC_DYSYMTAB"
          %w[ilocalsym nlocalsym iextdefsym nextdefsym iundefsym nundefsym tocoff ntoc modtaboff nmodtab
             extrefsymoff nextrefsyms indirectsymoff nindirectsyms extreloff nextrel locreloff nlocrel].zip(numbers(8, 18)).to_h
        when "LC_CODE_SIGNATURE", "LC_FUNCTION_STARTS", "LC_DATA_IN_CODE", "LC_DYLD_CHAINED_FIXUPS", "LC_DYLD_EXPORTS_TRIE"
          %w[dataoff datasize].zip(numbers(8, 2)).to_h
        else
          facts = { "command_code" => code, "command_offset" => offset, "command_sha256" => Digest::SHA256.hexdigest(@chunk) }
          if kind.end_with?("_DYLIB")
            pos, timestamp, current, compatibility = numbers(8, 4)
            raise Error, "Invalid dependency name." unless pos.between?(24, @chunk.size - 1)
            name = string(@chunk.byteslice(pos..))
            @dependencies << { "path" => name, "kind" => kind, "current_version" => version(current, true),
              "compatibility_version" => version(compatibility, true) } unless kind == "LC_ID_DYLIB"
            facts.merge!("name" => "#{name} (offset #{pos})", "time stamp" => timestamp,
              "current version" => version(current, true), "compatibility version" => version(compatibility, true))
          elsif kind.start_with?("LC_0x")
            @limits << "Unrecognized load commands are retained by index, code, size and digest."
          end
          facts
        end
      end

      def build
        platform, min, sdk, count = numbers(8, 4)
        raise Error, "Too many Mach-O build tools." if count > 1024
        fields = { "platform" => platform, "minos" => version(min), "sdk" => version(sdk), "ntools" => count }
        tools = Array.new(count) do |i|
          tool, release = numbers(24 + 8 * i, 2)
          suffix = count > 1 ? " ##{i + 1}" : ""
          fields["tool#{suffix}"] = tool
          fields["version#{suffix}"] = version(release)
          { "name" => TOOLS[tool] || tool.to_s, "version" => version(release) }
        end
        @builds << { "platform" => PLATFORMS[platform] || platform.to_s, "minimum_os" => version(min), "sdk" => version(sdk), "tools" => tools }
        fields
      end

      def segment(wide)
        start, stride = wide ? [72, 80] : [56, 68]
        ensure_bytes(start)
        vm, length, off, size = @chunk.unpack("@24#{wide ? @long : @order}4")
        raise Error, "Segment outside Mach-O slice." if off + size > @selected["size"]
        max, initial, count, flags = numbers(start - 16, 4)
        ensure_bytes(start + stride * count)
        @sections += count
        raise Error, "Too many Mach-O sections." if @sections > 20_000
        raw = @chunk.byteslice(8, 16)
        name = string(raw)
        prefix = count.positive? ? " #1" : ""
        fields = { "segname#{prefix}" => name, "segname#{prefix}_storage_hex" => raw.unpack1("H*"),
          "vmaddr" => vm, "vmsize" => length, "fileoff" => off, "filesize" => size, "maxprot" => max,
          "initprot" => initial, "nsects" => count, "flags#{prefix}" => flags }
        sections = Array.new(count) do |i|
          pos = start + stride * i
          section_name, segment_name = @chunk.unpack("@#{pos}a16a16")
          addr, bytes = @chunk.unpack("@#{pos + 32}#{wide ? @long : @order}2")
          values = numbers(pos + (wide ? 48 : 40), wide ? 8 : 7)
          offset, exponent, _, _, bits = values
          suffix = count > 1 ? " ##{i + 1}" : ""
          fields["sectname#{suffix}"] = string(section_name)
          fields["sectname#{suffix}_storage_hex"] = section_name.unpack1("H*")
          fields["segname ##{i + 2}"] = string(segment_name)
          fields["segname ##{i + 2}_storage_hex"] = segment_name.unpack1("H*")
          %w[addr size offset align reloff nreloc flags reserved1 reserved2 reserved3].take(2 + values.size).zip([addr, bytes] + values).each do |key, value|
            fields[key == "flags" ? "flags ##{i + 2}" : key + suffix] = value
          end
          section = { "segment" => string(segment_name), "name" => string(section_name), "address" => hex(addr),
            "size" => bytes, "file_offset" => offset, "alignment" => exponent < 53 ? 1 << exponent : nil,
            "flags" => [hex(bits)] }
          section["alignment_exponent"] = exponent if exponent >= 53
          section
        end
        @segments << { "name" => name, "vm_address" => hex(vm), "vm_size" => length, "file_offset" => off, "file_size" => size,
          "maximum_permissions" => permissions(max), "initial_permissions" => permissions(initial), "sections" => Darwin.coverage(sections) }
        first = @selected["offset"] + off
        @locations << { "kind" => "file-offset-range", "start" => first, "end" => first + size } if size.positive?
        fields
      end

      def read_symbols
        offset, count, strings, size = @symtab.values_at("symoff", "nsyms", "stroff", "strsize")
        wide = @selected["bits"] == 64
        stride = wide ? 16 : 12
        unless count <= 100_000 && offset + stride * count <= @selected["size"] && strings + size <= @selected["size"]
          raise Error, "Invalid or excessive Mach-O symbol table."
        end
        little = @selected["byte_order"] == "little"
        spec = (little ? "VCCv" : "NCCn") + (wide ? (little ? "Q<" : "Q>") : (little ? "V" : "N"))
        budget = 8 << 20
        count.times do |i|
          ref, flags, _, _, address = @image.bytes.unpack("@#{@selected['offset'] + offset + stride * i}#{spec}")
          next unless flags.anybits?(1) && flags.nobits?(0xe0) && ref.positive?
          raise Error, "Invalid symbol name index." if ref >= size
          name = string(@image.bytes.byteslice(@selected["offset"] + strings + ref, [size - ref, 4096].min))
          budget -= name.bytesize
          raise Error, "Excessive symbol text." if budget.negative?
          item = { "name" => name, "runtime_name" => name.delete_prefix("_"), "address" => nil, "source" => "LC_SYMTAB",
                   "weak" => nil, "reexport" => nil }
          if flags.nobits?(0x0e)
            @imports << item.merge("raw_name" => name, "name_status" => "exact", "addend" => nil)
          else
            item["address"] = hex(address) if @selected["file_type"] != 1
            @exports << item
          end
        end
      end

      def ensure_bytes(count)
        raise Error, "Truncated Mach-O command fields." if count > @chunk.bytesize
      end

      def numbers(offset, count)
        ensure_bytes(offset + count * 4)
        @chunk.unpack("@#{offset}#{@order}#{count}")
      end

      def string(raw)
        raw.partition("\0").first.force_encoding("UTF-8").scrub
      end

      def permissions(bits)
        { "read" => bits.anybits?(1), "write" => bits.anybits?(2), "execute" => bits.anybits?(4), "raw" => bits.to_s }
      end

      def version(number, full = false)
        major, minor, patch = number >> 16, number >> 8 & 255, number & 255
        full || patch.positive? ? "#{major}.#{minor}.#{patch}" : "#{major}.#{minor}"
      end

      def hex(value)
        "0x#{value.to_s(16)}"
      end
    end
  end
end
