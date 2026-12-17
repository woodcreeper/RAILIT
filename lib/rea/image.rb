module Rea
  # Immutable, file-backed address space. No target is loaded into a process.
  class Image
    Region = Data.define(:name, :address, :offset, :length, :flags) do
      def finish = address + length
      def include?(value) = value >= address && value < finish
      def file_offset(value) = offset + value - address

      def describe
        { "name" => name, "start" => "0x#{address.to_s(16)}", "end" => "0x#{finish.to_s(16)}",
          "readable" => flags.anybits?(4), "writable" => flags.anybits?(2), "executable" => flags.anybits?(1),
          "permissions" => { "available" => false, "reason" => "File declarations only" },
          "provenance" => "railit-file", "sections" => [] }
      end
    end
    attr_reader :bytes, :regions, :names, :functions, :format, :slice, :entry

    def initialize(bytes)
      @bytes = bytes.freeze
      @regions, @names, @functions = [], {}, {}
      @slice = 0
      @budget = 100_000
      @text_budget = 8 << 20
      header = Native.header(bytes)
      if header && header["format"] == "mach-o-universal"
        first = header.fetch("slices").first
        @slice, @extent = first.values_at("offset", "length")
        header = Native.header(data(0, [64, @extent].min))
        raise Error, "Invalid first Mach-O slice." unless header && header["format"] == "mach-o"
      end
      @format = header&.fetch("format", nil) || "file"
      @big = header&.fetch("byte_order", nil) == "big"
      @wide = header&.fetch("bits", nil) == 64
      case format
      when "elf" then elf
      when "mach-o" then macho(header)
      when "pe" then pe
      end
      # Data and relocatable objects without a loaded address space use file offsets.
      region("file", 0, 0, bytes.bytesize, 4) if regions.empty?
      @regions.sort_by!(&:address)
      @regions.each_cons(2) { |a, b| raise Error, "Ambiguous file mappings." if a.finish > b.address }
      @entry = @regions.first&.address unless @entry && locate(@entry)
    end

    def locate(address)
      region = @regions.bsearch { |r| r.finish > address }
      region if region&.include?(address)
    end

    def original_address(offset)
      region = file_order.bsearch { |r| r.offset + r.length > offset }
      region.address + offset - region.offset if region && region.offset <= offset
    end

    private

    def file_order
      @file_order ||= regions.sort_by(&:offset)
    end

    def data(pos, size)
      raise Error, "File structure exceeds snapshot." if pos.negative? || size.negative? || pos + size > (@extent || bytes.bytesize)
      bytes.byteslice(@slice + pos, size)
    end

    def word(pos, size = 4)
      pack = case size
      when 2 then @big ? "n" : "v"
      when 4 then @big ? "N" : "V"
      when 8 then @big ? "Q>" : "Q<"
      end
      data(pos, size).unpack1(pack)
    end

    def pointer(pos) = word(pos, @wide ? 8 : 4)

    def region(name, address, offset, length, flags)
      return if length.zero?
      raise Error, "Invalid file mapping." if offset + length > (@extent || bytes.bytesize) || address + length > 2**64
      raise Error, "Too many regions." if regions.size >= 4096
      @regions << Region.new(name, address, @slice + offset, length, flags)
    end

    def label(offset, size)
      data(offset, [size, 1024].min).split("\0", 2).first.to_s.force_encoding("UTF-8").scrub
    end

    def symbol(address, name, length = nil)
      return if name.empty?
      raise Error, "Symbol names exceed 8 MiB." if (@text_budget -= name.bytesize).negative?
      @names[address] ||= name
      @functions[address] = length if length
    end

    def rows(start, count, stride, minimum)
      raise Error, "Invalid or oversized table." if count.positive? && (stride < minimum || (@budget -= count).negative?)
      count.times { |i| yield start + i * stride, i }
    end

    def elf
      @entry = pointer(24)
      ph = pointer(@wide ? 32 : 28)
      sh = pointer(@wide ? 40 : 32)
      sizes = @wide ? 54 : 42
      rows(ph, word(sizes + 2, 2), word(sizes, 2), @wide ? 56 : 32) do |p, i|
        next unless word(p) == 1
        region("LOAD#{i}", pointer(p + (@wide ? 16 : 8)), pointer(p + (@wide ? 8 : 4)),
          pointer(p + (@wide ? 32 : 16)), word(p + (@wide ? 4 : 24)))
      end
      return if regions.empty? || sh.zero?
      stride, count = word(sizes + 4, 2), word(sizes + 6, 2)
      rows(sh, count, stride, @wide ? 64 : 40) do |s, _|
        next unless [2, 11].include?(word(s + 4))
        link = word(s + (@wide ? 40 : 24))
        next if link >= count
        strings = sh + stride * link
        start = pointer(strings + (@wide ? 24 : 16))
        size = pointer(strings + (@wide ? 32 : 20))
        width = pointer(s + (@wide ? 56 : 36))
        next if width.zero?
        rows(pointer(s + (@wide ? 24 : 16)), pointer(s + (@wide ? 32 : 20)) / width, width, @wide ? 24 : 16) do |pos, _|
          index = word(pos)
          next if index >= size || index.zero? || word(pos + (@wide ? 6 : 14), 2).zero?
          info = data(pos + (@wide ? 4 : 12), 1).ord & 15
          next unless [0, 1, 2, 10].include?(info)
          value = pointer(pos + (@wide ? 8 : 4))
          length = [2, 10].include?(info) ? pointer(pos + (@wide ? 16 : 8)) : nil
          symbol(value, label(start + index, size - index), length)
        end
      end
    end

    def macho(header)
      pos = @wide ? 32 : 28
      finish = pos + word(20)
      sections = []
      symbols = nil
      raise Error, "Too many Mach-O load commands." if header["load_commands"] > 65_536
      header["load_commands"].times do
        command, size = word(pos), word(pos + 4)
        raise Error, "Invalid load command." if size < 8 || pos + size > finish
        if command == (@wide ? 25 : 1)
          offset = pointer(pos + (@wide ? 40 : 32))
          flags = word(pos + (@wide ? 60 : 44))
          permissions = (flags & 1) << 2 | (flags & 2) | (flags & 4) >> 2
          region(label(pos + 8, 16), pointer(pos + 24), offset, pointer(pos + (@wide ? 48 : 36)), permissions)
          rows(pos + (@wide ? 72 : 56), word(pos + (@wide ? 64 : 48)), @wide ? 80 : 68, 68) do |s, _|
            sections << label(s, 16)
          end
        elsif command == 2
          symbols = (2..5).map { |i| word(pos + 4 * i) }
        elsif command == 0x80000028
          @main_offset = word(pos + 8, 8)
        end
        pos += size
      end
      @entry = original_address(@slice + @main_offset) if @main_offset
      return unless symbols
      table, count, start, size = symbols
      rows(table, count, @wide ? 16 : 12, 12) do |pos, _|
        index = word(pos)
        next if index.zero? || index >= size || (data(pos + 4, 1).ord & 0xfe) != 0x0e
        section = data(pos + 5, 1).ord
        next if section.zero?
        symbol(pointer(pos + 8), label(start + index, size - index), sections[section - 1] == "__text" ? 0 : nil)
      end
    end

    def pe
      header = word(60) + 4
      optional = header + 20
      length = word(header + 16, 2)
      return if length.zero?
      magic = word(optional, 2)
      raise Error, "Unsupported PE optional header." unless [0x10b, 0x20b].include?(magic)
      base = magic == 0x20b ? word(optional + 24, 8) : word(optional + 28)
      @entry = base + word(optional + 16)
      region("headers", base, 0, word(optional + 60), 4)
      rows(optional + length, word(header + 2, 2), 40, 40) do |s, _|
        props = word(s + 36)
        flags = ((props >> 29) & 1) | ((props >> 30) & 1) << 2 | ((props >> 31) & 1) << 1
        region(label(s, 8), base + word(s + 12), word(s + 20), word(s + 16), flags)
      end
    end
  end
end
