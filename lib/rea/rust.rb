require "zlib"

module Rea
  class Rust
    NAMES = %w[inspect_rust_binary].freeze
    DEFAULTS = { "max_structure_bytes" => 16 << 20, "max_wasm_sections" => 65_536, "max_rustc_hashes" => 4096,
      "max_compressed_dependency_bytes" => 1 << 20, "max_inflated_dependency_bytes" => 8 << 20,
      "max_dependency_inflate_ratio" => 64 }.freeze
    LIMITS = [
      "Embedded dependency metadata is file content. It does not authenticate package names, versions, sources, or the compiler that produced the binary.",
      "The reader checks .dep-v0 and selected read-only data sections for compiler path strings. It does not execute the image."
    ].freeze

    def self.call(name, args)
      new(args).read(name)
    end

    def initialize(args)
      @path = Rea.path(args["path"])
      @args = args.merge("path" => @path)
      producer = args.fetch("producer_limits", {})
      raise Error, "Invalid producer limits." unless producer.is_a?(Hash) && (producer.keys - %w[input_bytes output_bytes]).empty?
      @limits = DEFAULTS.merge(args.slice(*DEFAULTS.keys)).merge("input_bytes" => 128 << 20, "output_bytes" => 8 << 20).merge(producer)
      raise Error, "Expected positive limits." unless @limits.values.all? { |n| n.is_a?(Integer) && n.positive? }
      @bytes = Rea.read(@path, limit: [@limits["input_bytes"], 128 << 20].min)
      @sha = Digest::SHA256.hexdigest(@bytes)
      @hashes, @sections = {}, []
      @limitations = LIMITS.dup
    end

    def read(name)
      @header = Native.header(@bytes)
      @arch = @header&.fetch("architecture", nil)
      @bits, @order = @header&.values_at("bits", "byte_order")
      @format = @header&.fetch("format")
      raise Error, "Architecture selection requires a Mach-O image." if @args.key?("architecture") && !@format.to_s.start_with?("mach-o")
      case @format
      when "elf"
        raise Error, "Core dumps are unsupported." if @header["file_type"] == 4
        image = ElfTools::Image.new(@path, @limits, snapshot: @bytes)
        @sections = image.section_ranges(".dep-v0", ".rodata")
      when "pe"
        @bits, @order = pe_sections, "little"
      when "mach-o", "mach-o-universal" then macho_sections
      else wasm_sections
      end
      locations = [{ "kind" => "artifact-path", "path" => @path }]
      metadata = nil
      previous = 0
      @sections.sort_by { |_, offset, _| offset }.each do |label, offset, size|
        raise Error, "Invalid or overlapping section." if offset < previous || offset + size > @bytes.size
        previous = offset + size
        if label.end_with?(".dep-v0")
          raise Error, "Duplicate dependency section." if metadata
          metadata = dependencies(label, offset, size)
          locations << Pe.range(offset, size)
        else
          scan(offset, size)
        end
      end
      @limitations << "No .dep-v0 section was found. Absence of .dep-v0 does not mean the binary has no dependencies." unless metadata
      compiler = { "evidence_kind" => "inferred", "hashes" => @hashes.values } if @hashes.any?
      @hashes.each_value { |h| locations << Pe.range(h["file_offset"], 48) }
      subject = @subject || Evidence.subject(@path, @sha, @header ? @format : "file", @header && @arch)
      artifact = { "path" => @path, "file_name" => File.basename(@path), "sha256" => @sha, "bytes" => @bytes.size }
      result = { "artifact" => artifact, "format" => @format, "architecture" => @arch == "x86_64" ? "amd64" : @arch,
        "bits" => @bits, "byte_order" => @order, "auditable_metadata" => metadata, "rustc_commit" => compiler, "limitations" => @limitations }
      raise Error, "Rust report exceeds output limit." if JSON.generate(result).bytesize > @limits["output_bytes"]
      Evidence.create(subject, name, result, confidence: "observed", locations: locations, parameters: @args, limitations: @limitations)
    end

    private

    def pe_sections
      Pe.new(@bytes, @header)
      start = @bytes.unpack1("@60V") + 24
      length = @bytes.unpack1("@#{start - 4}v")
      size = @header["sections"] * 40
      raise Error, "Invalid PE table." if length < 2 || length + size > @limits["max_structure_bytes"] || start + length + size > @bytes.size
      @header["sections"].times do |i|
        at = start + length + 40 * i
        label, virtual, raw, pointer = @bytes.unpack("@#{at}Z8Vx4V2")
        next unless %w[.rdata .dep-v0].include?(label)
        @sections << [label, pointer, virtual.zero? ? raw : [raw, virtual].min]
      end
      { 0x10b => 32, 0x20b => 64 }.fetch(@bytes.unpack1("@#{start}v")) { raise Error, "Unsupported PE image." }
    end

    def macho_sections
      image = Darwin::Image.new(@bytes, architecture: @args["architecture"])
      slice = image.selected
      @format = "macho"
      @arch, @bits, @order = slice.values_at("name", "bits", "byte_order")
      @subject = image.subject(@path, @sha)
      raise Error, "Command table exceeds structural limit." if slice["command_bytes"] > @limits["max_structure_bytes"]
      Darwin::MachO.new(image).layout.first.each do |segment|
        segment.dig("sections", "items").each do |section|
          label = "#{section["segment"]},#{section["name"]}"
          next unless %w[__DATA,.dep-v0 __TEXT,__const __TEXT,__cstring].include?(label)
          offset, length = section.values_at("file_offset", "size")
          raise Error, "Section exceeds Mach-O slice." if offset + length > slice["size"]
          @sections << [label, offset + slice["offset"], length]
        end
      end
    end

    def wasm_sections
      @format, @arch, @order = "wasm", "wasm", "little"
      raise Error, "Expected ELF, PE, Mach-O or Core WebAssembly." unless @bytes.start_with?("\0asm\x01\0\0\0")
      io = StringIO.new(@bytes)
      io.pos = 8
      count = 0
      until io.eof?
        raise Error, "Too many WebAssembly sections." if (count += 1) > @limits["max_wasm_sections"]
        id = io.getbyte
        length = Wasm.unsigned(io)
        finish = io.pos + length
        raise Error, "Truncated WebAssembly section." if finish > io.size
        if id.zero?
          size = Wasm.unsigned(io)
          raise Error, "Invalid custom section." if io.pos + size > finish
          @sections << [".dep-v0", io.pos, finish - io.pos] if size == 7 && io.read(size) == ".dep-v0"
        elsif id == 11
          raise Error, "Duplicate data section." if @sections.any? { |row| row.first == "data" }
          @sections << ["data", io.pos, length]
        end
        io.pos = finish
      end
    end

    def scan(offset, length)
      @bytes.byteslice(offset, length).scan(%r{/rustc/([0-9a-f]{40})/}n) do |hash,|
        next if @hashes.key?(hash)
        raise Error, "Too many compiler hashes." if @hashes.size >= [@limits["max_rustc_hashes"], 65_536].min
        @hashes[hash] = { "hash" => hash, "file_offset" => offset + Regexp.last_match.begin(0) }
      end
    end

    def dependencies(label, offset, size)
      raise Error, "Compressed dependencies exceed limit." if size > @limits["max_compressed_dependency_bytes"]
      limit = [size * @limits["max_dependency_inflate_ratio"], @limits["max_inflated_dependency_bytes"], 16 << 20].min
      text = "".b
      inflater = Zlib::Inflate.new
      inflater.inflate(@bytes.byteslice(offset, size)) do |chunk|
        raise Error, "Inflated dependencies exceed limit." if text.size + chunk.size > limit
        text << chunk
      end
      raise Error, "Invalid compressed stream." unless inflater.finished? && inflater.total_in == size
      data = Rea.json(text)
      rows = data["packages"] if data.is_a?(Hash)
      raise Error, "Invalid package list." unless rows.is_a?(Array) && rows.size <= 32_768
      version = data["format"]
      raise Error, "Invalid version." unless version.nil? || (version.is_a?(Integer) && version.between?(0, 0xffffffff))
      edges, roots = [], []
      packages = rows.map.with_index do |row, index|
        unless row.is_a?(Hash) && %w[name version source].all? { |k| row[k].is_a?(String) && !row[k].empty? } &&
            [nil, "runtime", "build"].include?(row["kind"]) && [true, false].include?(row.fetch("root", false)) &&
            (!row.key?("features") || (row["features"].is_a?(Array) && row["features"].all? { |s| s.is_a?(String) && !s.empty? }))
          raise Error, "Malformed package declaration."
        end
        deps = row.fetch("dependencies", [])
        raise Error, "Invalid dependencies." unless deps.is_a?(Array) && deps.size + edges.size <= 131_072
        deps.each do |target|
          raise Error, "Dependency outside inventory." unless target.is_a?(Integer) && target.between?(0, rows.size - 1)
          edges << { "from_index" => index, "to_index" => target }
        end
        roots << index if row["root"]
        row.slice("name", "version", "source").merge("kind" => row["kind"], "dependencies" => deps,
          "features" => row["features"], "root" => row.fetch("root", false))
      end
      raise Error, "Multiple package roots." if roots.size > 1
      { "section_name" => label, "file_offset" => offset, "section_bytes" => size, "compressed_bytes" => size,
        "uncompressed_bytes" => text.size, "format_version" => version, "packages" => packages,
        "root_package_index" => roots.first, "dependency_edges" => edges, "cyclic_dependency_indices" => cycles(packages) }
    rescue Zlib::Error
      raise Error, "Invalid compressed dependency table."
    ensure
      inflater&.close
    end

    # Two iterative depth-first passes avoid overflowing the stack on long chains.
    def cycles(packages)
      reverse = Array.new(packages.size) { [] }
      seen, order, cyclic = {}, [], []
      packages.each_index do |start|
        stack = [start]
        while (id = stack.pop)
          if id.negative?
            order << ~id
          elsif !seen[id]
            seen[id] = true
            stack << ~id
            packages[id]["dependencies"].each do |target|
              reverse[target] << id
              stack << target unless seen[target]
            end
          end
        end
      end
      order.reverse_each do |start|
        next unless seen.delete(start)
        component = [start]
        component.each { |id| reverse[id].each { |p| component << p if seen.delete(p) } }
        cyclic.concat(component) if component.size > 1 || reverse[start].include?(start)
      end
      cyclic.sort
    end
  end
end
