module Rea
  class Labview
    NAMES = %w[inspect_labview_artifact].freeze
    PROVIDER = { "id" => "rea-labview-rsrc", "name" => "REA LabVIEW RSRC parser", "version" => "1" }.freeze
    MAGIC = "RSRC\r\n".b.freeze
    MAX_SECTIONS = 4096
    MAX_BYTES = 64 << 20

    def self.call(name, args)
      path = Rea.path(args.fetch("path"))
      bytes = Rea.read(path, limit: 256 << 20)
      sha = Digest::SHA256.hexdigest(bytes)
      result = new(bytes).parse
      result["artifact"] = { "path" => path, "bytes" => bytes.size, "sha256" => sha }
      Evidence.create(Evidence.subject(path, sha, "file"), name, result, provider: PROVIDER,
        parameters: { "path" => path }, confidence: "observed", limitations: result["limitations"],
        locations: [{ "kind" => "artifact-path", "path" => path }], caller_input_path: args["path"])
    end

    def initialize(bytes)
      @offset, @count, @complete = 0, 1, true
      if bytes.start_with?(MAGIC)
        @bytes = bytes
      else
        @offset, size, @count, @complete = Resources.new(bytes).largest
        @bytes = bytes.byteslice(@offset, size)
      end
      @compressed = @decoded = MAX_BYTES
      @cache, @omissions = {}, Hash.new(0)
    end

    def parse
      container = header
      blocks = block_tables.map do |id, start, count|
        sections = Array.new(count) { |i| section(id, start + i * 20) }
        { "identifier" => id, "sections" => sections }
      end
      ids = blocks.map { |block| block["identifier"] }
      program = ids.include?("LVzp")
      coverage = @version ? "observed" : (ids.include?("vers") ? "unknown" : "absent")
      missing = @offset.zero? || @count > 1 || !@complete || program ? "unknown" : "absent"
      diagram = ids.any? { |id| id.start_with?("BDH") } ? "present" : missing
      panel = ids.any? { |id| id.start_with?("FPH") } ? "present" : missing
      { "container" => container, "labview_version" => @version, "version_coverage" => coverage,
        "block_diagram" => diagram, "front_panel" => panel, "blocks" => blocks,
        "limitations" => limitations(coverage, program, diagram, panel) }
    end

    private

    def text(at, size)
      @bytes.byteslice(at, size).encode("UTF-8", "ISO-8859-1")
    end

    def header
      raise Error, "Truncated RSRC header." if @bytes.size < 32
      @info, info_size, @data, data_size = @bytes.unpack("@16N4")
      @info_end, @data_end = @info + info_size, @data + data_size
      if @info < 32 || @data < 32 || info_size < 52 || @info_end > @bytes.size || @data_end > @bytes.size
        raise Error, "Invalid RSRC data or info range."
      end
      if data_size.positive? && @data < @info_end && @info < @data_end
        raise Error, "RSRC data and info sections overlap."
      end
      { "kind" => @offset.zero? ? "rsrc" : "pe-rcdata-rsrc", "embedded_containers" => @count,
        "file_offset" => @offset, "format_version" => @bytes.unpack1("@6n"), "file_type" => text(8, 4),
        "creator" => text(12, 4), "data_offset" => @data, "data_bytes" => data_size,
        "info_offset" => @info, "info_bytes" => info_size }
    end

    # Names follow the last section table, even when the tables are out of order.
    def block_tables
      relative, length = @bytes.unpack("N2", offset: @info + 44)
      base, limit = @info + relative, [@info + length, @info_end].min
      raise Error, "Invalid RSRC block list." if relative < 52 || base + 4 > limit
      count = @bytes.unpack1("N", offset: base) + 1
      first = base + 4 + count * 12
      raise Error, "Truncated or oversized RSRC block table." if first > limit || count > MAX_SECTIONS
      total, @names = 0, first
      Array.new(count) do |i|
        pos = base + 4 + i * 12
        last, offset = @bytes.unpack("N2", offset: pos + 4)
        start, size = base + offset, last + 1
        total += size
        @names = [@names, start + size * 20].max
        if start < first || @names > limit || total > MAX_SECTIONS
          raise Error, "Invalid or oversized RSRC section table."
        end
        [text(pos, 4), start, size]
      end
    end

    def section_name(relative)
      return if relative == 0xffffffff
      pos = @names + relative
      raise Error, "Truncated RSRC section name." if pos >= @info_end || pos + 1 + @bytes.getbyte(pos) > @info_end
      text(pos + 1, @bytes.getbyte(pos))
    end

    def section(id, at)
      index, name, relative = @bytes.unpack("l>Nx4N", offset: at)
      pos = @data + relative
      raise Error, "Truncated RSRC section header." if pos + 4 > @data_end
      size = @bytes.unpack1("N", offset: pos)
      raise Error, "RSRC section exceeds the data range." if pos + 4 + size > @data_end
      coding, decoded, reason = @cache[[id, pos]] ||= decode(id, pos + 4, size)
      @omissions[reason] += 1 if reason
      { "index" => index, "name" => section_name(name), "stored_bytes" => size,
        "decoded_bytes" => decoded, "coding" => coding }
    end

    def decode(id, pos, size)
      return ["xor"] if id == "LVzp"
      plain = size < 6 || %w[LIBN RTSG PICC].include?(id)
      unless plain
        declared, cmf, flag = @bytes.unpack("NC2", offset: pos)
        plain = (cmf & 15) != 8 || cmf >= 128 || (cmf * 256 + flag) % 31 != 0
      end
      if plain
        version(@bytes.byteslice(pos, 4)) if id == "vers" && size >= 4
        return ["none"]
      end
      return ["unknown", nil, :dictionary] if flag.anybits?(0x20)
      return ["unknown", nil, :compressed] if size > @compressed
      return ["unknown", nil, :decoded] if declared > @decoded
      @compressed -= size
      @decoded -= declared
      prefix = inflate(pos + 4, size - 4, declared)
      return ["unknown", nil, :invalid] unless prefix
      version(prefix) if id == "vers" && declared >= 4
      ["zlib", declared]
    end

    # Count output incrementally. Only the first version word is needed.
    def inflate(pos, size, expected)
      require "zlib"
      stream = Zlib::Inflate.new
      prefix = "".b
      stream.inflate(@bytes.byteslice(pos, size)) do |chunk|
        return if stream.total_out > expected
        prefix << chunk.byteslice(0, 4 - prefix.size) if prefix.size < 4
      end
      prefix if stream.finished? && stream.total_out == expected
    rescue Zlib::Error
      nil
    ensure
      stream&.close
    end

    def version(word)
      tens, ones, minor = word.unpack1("H3").chars
      return unless [tens, ones, minor].all? { |digit| digit <= "9" }
      @version ||= "#{(tens + ones).to_i}.#{minor}"
    end

    def omission(reason, count)
      one = count == 1
      sections = one ? "1 zlib section" : "#{count} zlib sections"
      subject = one ? "it was" : "they were"
      case reason
      when :dictionary
        "#{sections} #{one ? 'declares' : 'declare'} a zlib preset dictionary (FDICT) that the container does not supply, so #{subject} not decoded."
      when :invalid
        "#{sections} #{one ? 'carries' : 'carry'} a zlib header but #{one ? 'does' : 'do'} not inflate to the declared length, so #{subject} not decoded."
      else
        budget = reason == :compressed ? "compressed-input" : "decoded-output"
        "#{sections} #{one ? 'was' : 'were'} not decoded because the container reached its fixed #{MAX_BYTES}-byte #{budget} allowance. This release has no override; the stored bytes are inventoried but not decoded."
      end
    end

    def limitations(coverage, program, diagram, panel)
      notes = ["Stored section bytes are inventoried; only zlib-coded sections are decoded, and no section payload is returned."]
      notes << "The file carries #{@count} embedded RSRC containers; only the largest was inventoried, and the others were not examined." if @count > 1
      notes << "The selected file is a direct RSRC container: this reader cannot establish from its content whether it is a VI, a control, or an .llb archive whose member VIs were not opened." if @offset.zero?
      notes << "Part of the PE resource tree could not be examined, so heap presence is unknown for that content." unless @complete
      @omissions.each { |reason, count| notes << omission(reason, count) }
      notes << "The container has a vers section whose content could not be decoded, so the version is unknown rather than absent." if coverage == "unknown"
      notes << "The inspected container carries an embedded program tree (LVzp) that this reader does not decode." if program
      notes << "The inspected container has no block-diagram heap block (BDH*); source-level block diagrams are not present in that container." if diagram == "absent"
      notes << "No block-diagram heap block (BDH*) was found in the inspected container, and unexamined content could still hold one, so diagram presence is unknown." if diagram == "unknown"
      notes << "The inspected container has no front-panel heap block (FPH*); front-panel object details are not present in that container." if panel == "absent"
      notes << "No front-panel heap block (FPH*) was found in the inspected container, and unexamined content could still hold one, so front-panel presence is unknown." if panel == "unknown"
      notes
    end

    # Walk only PE RCDATA directory entries. Arbitrary RSRC strings in other
    # sections or appended data are not evidence of a LabVIEW container.
    class Resources
      def initialize(bytes)
        @bytes = bytes
        @visited, @found = {}, {}
        @entries, @complete = 0, true
      end

      def largest
        layout
        visit(0, 0)
        raise Error, "Part of the PE resource tree could not be read." if @found.empty? && !@complete
        raise Error, "No embedded LabVIEW RSRC resource found." if @found.empty?
        [*@found.keys.max_by(&:last), @found.size, @complete]
      end

      private

      def layout
        header = Native.header(@bytes) if @bytes.start_with?("MZ")
        raise Error, "Choose a LabVIEW RSRC container or a PE file." unless header
        optional = @bytes.unpack1("@60V") + 24
        length = @bytes.unpack1("v", offset: optional - 4)
        sections = optional + length
        count = header.fetch("sections")
        raise Error, "Truncated PE section table." if sections + 40 * count > @bytes.size || length < 2
        directories = { 0x10b => 96, 0x20b => 112 }[@bytes.unpack1("v", offset: optional)]
        unless directories && length >= directories + 24 && @bytes.unpack1("V", offset: optional + directories - 4) >= 3
          raise Error, "Missing PE resource directory."
        end
        @ranges = [[0, @bytes.unpack1("V", offset: optional + 60), 0]]
        count.times do |i|
          virtual, rva, size, raw = @bytes.unpack("V4", offset: sections + 40 * i + 8)
          next if size.zero?
          raise Error, "Truncated PE section." if raw + size > @bytes.size
          size = virtual if virtual.between?(1, size)
          @ranges << [rva, rva + size, raw]
        end
        @ranges.sort_by!(&:first)
        @ranges.each_cons(2) { |a, b| raise Error, "Overlapping PE sections." if a[1] > b[0] }
        rva = @bytes.unpack1("V", offset: optional + directories + 16)
        @root, @remaining = map(rva, 16) unless rva.zero?
        raise Error, "Invalid PE resource directory." unless @root
      end

      def map(rva, size)
        start, finish, raw = @ranges.bsearch { |_, last, _| last > rva }
        return unless start && rva >= start && rva + size <= finish && rva + size <= 0x100000000
        pos = raw + rva - start
        [pos, [finish - rva, @bytes.size - pos].min] if pos + size <= @bytes.size
      end

      def visit(relative, depth)
        return @complete = false if depth > 3 || relative + 16 > @remaining
        return if @visited[relative]
        @visited[relative] = true
        raise Error, "Too many PE resource directories." if @visited.size > 1024
        count = @bytes.unpack("v2", offset: @root + relative + 12).sum
        return @complete = false if relative + 16 + count * 8 > @remaining
        @entries += count
        raise Error, "Too many PE resource entries." if @entries > 4096
        count.times do |i|
          id, target = @bytes.unpack("V2", offset: @root + relative + 16 + i * 8)
          next if depth.zero? && id != 10
          target.anybits?(0x80000000) ? visit(target & 0x7fffffff, depth + 1) : resource(target)
        end
      end

      def resource(relative)
        return @complete = false if relative + 16 > @remaining
        rva, size = @bytes.unpack("V2", offset: @root + relative)
        return if size < MAGIC.size
        pos, = map(rva, size)
        return @complete = false unless pos
        return unless @bytes.byteslice(pos, MAGIC.size) == MAGIC
        @found[[pos, size]] = true
        raise Error, "Too many embedded RSRC containers." if @found.size > 64
      end
    end
  end
end
