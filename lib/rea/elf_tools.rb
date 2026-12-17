module Rea
  module ElfTools
    NAMES = %w[inspect_elf_notes inspect_elf_debug_link].freeze
    ARCHITECTURES = Native::ELF.merge(94 => "xtensa", 164 => "hexagon").freeze
    LIMITS = {
      "max_file_bytes" => [64 << 20, 64, 512 << 20], "max_entries" => [128, 1, 256],
      "max_structure_bytes" => [16 << 20, 64, 512 << 20], "max_candidate_bytes" => [0xffffffff, 1, 2**53 - 1]
    }.freeze

    def self.call(name, args)
      notes = name == "inspect_elf_notes"
      if args.key?("max_candidate_bytes") && !args.key?("candidate_path")
        raise Error, "max_candidate_bytes requires candidate_path."
      end
      limits = LIMITS.to_h do |key, (default, minimum, maximum)|
        value = args.fetch(key, default)
        raise Error, "Invalid #{key}." unless value.is_a?(Integer) && value.between?(minimum, maximum)
        [key, value]
      end
      params = args.dup
      %w[path candidate_path].each { |key| params[key] = Rea.path(params[key]) if params.key?(key) }
      path = params.fetch("path")
      params.merge!(limits.slice("max_file_bytes", "max_entries")) if notes
      image = Image.new(path, limits)
      result = image.header.merge(notes ? image.notes : image.debug_link(params["candidate_path"]))
      subject = Evidence.subject(path, result.dig("artifact", "sha256"), "elf", ARCHITECTURES[result["machine"]])
      locations = params.slice("path", "candidate_path").values.map { |file| { "kind" => "artifact-path", "path" => file } }
      rows = notes ? result["tables"] : result.values_at("debuglink", "debugaltlink", "debugdata")
      rows.filter_map { |row| row["location"] }.each do |range|
        locations << { "kind" => "file-offset-range", "start" => range["offset"], "end" => range["offset"] + range["bytes"] }
      end
      provider = { "id" => name.sub("inspect_", "rea-").tr("_", "-"), "version" => "1",
        "name" => notes ? "REA ELF note parser" : "REA ELF debug-link parser" }
      record = Evidence.create(subject, name, result, confidence: "observed", provider: provider, parameters: params,
        locations: locations, limitations: result["limitations"], caller_input_path: args["path"])
      record["caller_input_paths"] = args.slice("candidate_path") if args.key?("candidate_path")
      record
    end

    class Image
      attr_reader :header, :crc, :identity_issue

      def initialize(path, limits, candidate: false, snapshot: nil)
        @limits = limits
        @name_limitations = []
        @sections, @programs = [], []
        @header = { "format" => nil, "byte_order" => nil }
        if snapshot
          @bytes = snapshot
          @header["artifact"] = { "bytes" => snapshot.bytesize }
        else
          read_file(path, candidate)
        end
        native = Native.header(@bytes)
        unless native && native["format"] == "elf" && @bytes.getbyte(6) == 1
          raise Error, "Expected a supported ELF32 or ELF64 image." unless candidate
          @identity_issue = @bytes.start_with?("\x7fELF") ? "candidate_elf_malformed" : "candidate_not_elf"
          return
        end
        @large = native["bits"] == 64
        @half, @int, wide = native["byte_order"] == "little" ? %w[v V Q<] : %w[n N Q>]
        @word = @large ? wide : @int
        type = native["file_type"]
        @header.merge!("format" => "elf#{native['bits']}", "byte_order" => native["byte_order"],
          "machine" => native["machine"], "type" => type, "type_name" => %w[unknown relocatable executable shared][type] || "unknown")
        @identity_issue = "candidate_build_id_unknown" if @bytes.bytesize < @header["artifact"]["bytes"]
        directory unless @identity_issue
      end

      def presence(*names)
        return "not_elf" if @identity_issue == "candidate_not_elf"
        return "unknown" if @identity_issue
        found = @sections.select { |item| names.include?(item[:name]) }
        return "present" if found.any? { |item| backed?(item) }
        found.empty? && @name_limitations.empty? ? "absent" : "unknown"
      end

      def section_ranges(*names)
        raise Error, "Incomplete ELF section names." if @name_limitations.any?
        @sections.filter_map do |item|
          next unless names.include?(item[:name])
          raise Error, "Invalid or compressed ELF section." if item[:compressed] || !backed?(item)
          item.values_at(:name, :offset, :size)
        end
      end

      private

      # Both paths come exclusively from the caller. Never open a section name or a lookup hint.
      def read_file(path, candidate)
        require "zlib" if candidate
        File.open(path, File::RDONLY | File::NONBLOCK | File::NOFOLLOW) do |io|
          io.binmode
          stat = io.stat
          raise Error, "Expected a regular file." unless stat.file?
          key = candidate ? "max_candidate_bytes" : "max_file_bytes"
          raise Error, "File exceeds #{key}." if stat.size > @limits[key]
          @bytes = io.read(64) || "".b
          if @bytes.start_with?("\x7fELF") && @bytes.bytesize >= 18 && ["\0\4", "\4\0"].include?(@bytes.byteslice(16, 2))
            raise Error, "ELF core dumps are outside this metadata reader."
          end
          digest = Digest::SHA256.new.update(@bytes)
          @crc = Zlib.crc32(@bytes) if candidate
          remaining = stat.size - @bytes.bytesize
          while remaining.positive?
            part = io.read([remaining, 256 << 10].min)
            raise Error, "Truncated file." unless part
            digest.update(part)
            @crc = Zlib.crc32(part, @crc) if candidate
            @bytes << part if stat.size <= @limits["max_file_bytes"]
            remaining -= part.bytesize
          end
          after = io.stat
          raise Error, "File changed while reading." if after.size != stat.size || after.mtime != stat.mtime || after.ctime != stat.ctime
          @header["artifact"] = { "path" => path, "sha256" => digest.hexdigest, "bytes" => stat.size }
        end
      end

      def directory
        raise Error, "Invalid ELF version." unless @bytes.unpack1(@int, offset: 20) == 1
        phoff, shoff = @bytes.unpack("#{@word}2", offset: @large ? 32 : 28)
        header, phsize, phnum, shsize, shnum, names = @bytes.unpack("#{@half}6", offset: @large ? 52 : 40)
        raise Error, "Invalid ELF header size." unless header.between?(@large ? 64 : 52, @bytes.bytesize)
        if shnum >= 0xff00 || (shoff.zero? && (!shnum.zero? || !names.zero? || phnum == 0xffff))
          raise Error, "Invalid ELF section table declaration."
        end
        if shoff.positive? && (shnum.zero? || names == 0xffff || phnum == 0xffff)
          zero = section(shoff)
          if zero[:type] != 0 || (shnum.zero? && zero[:size] < 0xff00) ||
              (names == 0xffff && zero[:link] < 0xff00) || (phnum == 0xffff && zero[:info] < 0xffff)
            raise Error, "Invalid ELF extended numbering."
          end
          shnum = zero[:size] if shnum.zero?
          names = zero[:link] if names == 0xffff
          phnum = zero[:info] if phnum == 0xffff
        end
        if phsize * phnum + shsize * shnum > @limits["max_structure_bytes"] || shnum + phnum > 131_072
          raise Error, "ELF header tables exceed structural limits."
        end
        [[phoff, phnum, phsize, @large ? 56 : 32], [shoff, shnum, shsize, @large ? 64 : 40]].each do |offset, count, width, minimum|
          next if count.zero?
          if offset < header || width < minimum || offset + count * width > @bytes.bytesize
            raise Error, "Invalid ELF header table."
          end
        end
        phnum.times do |index|
          at = phoff + index * phsize
          next unless @bytes.unpack1(@int, offset: at) == 4
          values = @bytes.unpack(@large ? "#{@word}6" : "#{@int}7", offset: at + (@large ? 8 : 4))
          @programs << { index: index, offset: values[0], size: values[3], align: values.last }
        end
        @sections = Array.new(shnum) { |i| section(shoff + i * shsize).merge(index: i) }
        return if shnum.zero?
        if names.zero?
          @name_limitations << "ELF section names are unavailable because no section-name string table is declared."
          return
        end
        table = @sections[names]
        raise Error, "Invalid ELF section-name table." unless table && table[:type] == 3 && backed?(table)
        raise Error, "Compressed ELF section names require the compatibility engine." if table[:compressed]
        labels = @bytes.byteslice(table[:offset], table[:size])
        budget = @limits["max_structure_bytes"]
        @sections.each do |item|
          offset = item[:label]
          if offset >= labels.bytesize
            @name_limitations << "ELF section names are incomplete because a name offset is outside its string table."
          elsif (stop = labels.index("\0", offset))
            raise Error, "ELF section names exceed structural limits." if (budget -= stop - offset).negative?
            item[:name] = latin(labels.byteslice(offset, stop - offset))
          else
            raise Error, "ELF section names exceed structural limits." if (budget -= labels.bytesize - offset).negative?
            @name_limitations << "ELF section names are incomplete because a name is not NUL-terminated."
          end
        end
        @name_limitations.uniq!
      end

      def section(at)
        raise Error, "Truncated ELF section header." if at + (@large ? 64 : 40) > @bytes.bytesize
        label, type, flags, _, offset, size, link, info, align = @bytes.unpack("#{@int}2#{@word}4#{@int}2#{@word}", offset: at)
        { label: label, type: type, compressed: (flags & 0x800) != 0, offset: offset, size: size, link: link, info: info, align: align }
      end

      def backed?(item) = item[:type] != 8 && item[:offset] + item[:size] <= @bytes.bytesize
      def latin(bytes) = bytes.force_encoding("ISO-8859-1").encode("UTF-8")
      def location(offset, size) = { "offset" => offset, "bytes" => size }
    end
  end
end

require_relative "elf_tools/notes"
require_relative "elf_tools/debug_link"
