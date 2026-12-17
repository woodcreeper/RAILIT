module Rea
  class Devicetree
    NAMES = %w[inspect_devicetree].freeze
    PROVIDER = { "id" => "rea-devicetree", "name" => "REA flattened devicetree parser", "version" => "1" }.freeze
    LIMITS = {
      "max_file_bytes" => [4 << 20, 40, 16 << 20], "max_nodes" => [8192, 1, 65_536],
      "max_properties" => [32_768, 1, 262_144], "max_depth" => [64, 1, 256],
      "max_decoded_bytes" => [32 << 20, 1024, 256 << 20]
    }.freeze
    HEADER = %w[magic totalsize off_dt_struct off_dt_strings off_mem_rsvmap version last_comp_version
      boot_cpuid_phys size_dt_strings size_dt_struct].freeze
    STRINGS = %w[compatible model status bootargs stdout-path].freeze
    HANDLES = %w[phandle linux,phandle].freeze
    REFERENCES = %w[interrupt-parent remote-endpoint msi-parent].freeze
    CELLS = (HANDLES + REFERENCES + %w[#address-cells #size-cells]).freeze

    def self.call(name, args)
      limits = LIMITS.to_h do |key, (default, min, max)|
        value = args.fetch(key, default)
        raise Error, "Invalid #{key}." unless value.is_a?(Integer) && value.between?(min, max)
        [key, value]
      end
      path = Rea.path(args.fetch("path"))
      bytes = Rea.read(path, limit: limits["max_file_bytes"])
      sha = Digest::SHA256.hexdigest(bytes)
      result = new(bytes, limits).parse
      result["artifact"] = { "path" => path, "sha256" => sha, "bytes" => bytes.bytesize }
      Evidence.create(Evidence.subject(path, sha, "file"), name, result, provider: PROVIDER,
        parameters: limits.merge("path" => path), confidence: "observed", limitations: result["limitations"],
        locations: [{ "kind" => "artifact-path", "path" => path }], caller_input_path: args["path"])
    end

    def initialize(bytes, limits)
      @bytes, @limits = bytes, limits
      @remaining = limits["max_decoded_bytes"]
      @nodes, @stack, @limitations = [], [], []
      @props, @names, @handles = {}, {}, {}
      @padding = @properties = 0
    end

    def parse
      header = read_header
      reserved = reservations
      structure
      if @padding.positive?
        @limitations << "FDT structure padding contains #{@padding} nonzero #{@padding == 1 ? 'byte' : 'bytes'}. The first is at file offset #{@first_pad}."
      end
      tail = @bytes.bytesize - header["totalsize"]
      if tail.positive?
        @limitations << "The FDT header declares totalsize #{header['totalsize']}; #{tail} trailing #{tail == 1 ? 'byte was' : 'bytes were'} not examined."
        @partial = true
      end
      @limitations << "Raw property previews are limited to 256 bytes; offsets and lengths identify complete values in the hashed artifact."
      @limitations << "Phandle references cover only single-cell interrupt-parent, remote-endpoint and msi-parent; binding-specific arrays and overlays are not resolved."
      @nodes.each do |node|
        path = node["path"]
        handles(path)
        registers(path, node["parent"], @props[path]["reg"]) if node["parent"] && @props[path]["reg"]
      end
      coverage = { "status" => @partial ? "partial" : "complete", "examined_nodes" => @nodes.size, "examined_properties" => @properties }
      coverage["trailing_bytes"] = tail if tail.positive?
      { "header" => header, "reservations" => reserved, "nodes" => @nodes, "references" => references,
        "summary" => summary, "coverage" => coverage, "limitations" => @limitations }
    end

    private

    def read_header
      magic, total, start, strings, map, version, compat, cpu, size, length = @bytes.unpack("N10")
      raise Error, "Expected a flattened devicetree." unless magic == 0xd00dfeed && version && compat
      raise Error, "Unsupported FDT version." if version < 16 || (version > 17 && compat > 17)
      width = version >= 17 ? 40 : 36
      raise Error, "Invalid FDT header." unless total.between?(width, @bytes.bytesize) && compat <= version
      raise Error, "Misaligned FDT block." unless start % 4 == 0 && map % 8 == 0
      length = nil if version == 16
      @declared = !length.nil?
      blocks = [total, map]
      blocks << strings if size.positive?
      @end = length ? start + length : blocks.select { |offset| offset > start }.min || total
      @map_end = (blocks - [map] + [start]).select { |offset| offset >= map }.min || total
      ranges = [[0, width], [start, @end], [strings, strings + size], [map, @map_end]]
      raise Error, "Truncated FDT reservation map." if @map_end < map + 16
      ranges.each { |a, b| raise Error, "FDT block exceeds image." unless a <= b && b <= total }
      ranges.reject { |a, b| a == b }.sort.each_cons(2) do |left, right|
        raise Error, "Overlapping FDT blocks." if left.last > right.first
      end
      @cursor, @strings, @string_end, @map = start, strings, strings + size, map
      HEADER.zip([magic, total, start, strings, map, version, compat, cpu, size, length]).to_h
    end

    def charge(size)
      raise Error, "Exceeded max_decoded_bytes." if (@remaining -= size).negative?
    end

    def reservations
      list = []
      at = @map
      while at + 16 <= @map_end
        address, size = @bytes.unpack("Q>2", offset: at)
        return list if address.zero? && size.zero?
        raise Error, "Exceeded max_properties." if list.size >= @limits["max_properties"]
        charge(128)
        list << { "offset" => at, "address" => "0x#{address.to_s(16)}", "size" => "0x#{size.to_s(16)}" }
        at += 16
      end
      raise Error, "Unterminated FDT reservation map."
    end

    def text(at, stop)
      ending = @bytes.index("\0", at)
      raise Error, "Unterminated FDT name." unless ending && ending < stop
      charge((ending - at) * 2)
      value = @bytes.byteslice(at, ending - at)
      raise Error, "Non-ASCII FDT name." unless value.match?(/\A[ -~]*\z/)
      value
    end

    def advance(ending)
      @cursor = (ending + 3) & ~3
      raise Error, "Truncated FDT structure." if @cursor > @end
      (ending...@cursor).each do |at|
        next if @bytes.getbyte(at).zero?
        @first_pad ||= at
        @padding += 1
      end
    end

    def structure
      while @cursor + 4 <= @end
        offset = @cursor
        @cursor += 4
        case @bytes.unpack1("N", offset: offset)
        when 1 then node(offset)
        when 2 then raise Error, "Unbalanced FDT_END_NODE." unless @stack.pop
        when 3 then property
        when 4 then next
        when 9
          raise Error, "Premature FDT_END." unless @stack.empty? && @nodes.any?
          raise Error, "Data after FDT_END." if @declared && @cursor != @end
          return
        else raise Error, "Unknown FDT structure token."
        end
      end
      raise Error, "Missing FDT_END."
    end

    def node(offset)
      raise Error, "Exceeded max_depth." if @stack.size >= @limits["max_depth"]
      raise Error, "Exceeded max_nodes." if @nodes.size >= @limits["max_nodes"]
      name = text(@cursor, @end)
      advance(@cursor + name.length + 1)
      parent = @stack.last&.fetch("path")
      if name.include?("/") || (parent ? name.empty? : @nodes.any? || !name.empty?)
        raise Error, "Invalid FDT node name or multiple roots."
      end
      charge(parent.to_s.length * 4 + name.length * 2 + 128)
      path = "#{parent unless parent == '/'}/#{name}"
      raise Error, "Duplicate FDT node." if @props.key?(path)
      @props[path] = {}
      @nodes << { "path" => path, "parent" => parent, "offset" => offset, "properties" => [] }
      @stack << @nodes.last
    end

    def property
      owner = @stack.last
      raise Error, "FDT properties must precede children." unless owner && owner.equal?(@nodes.last)
      raise Error, "Truncated FDT property." if @cursor + 8 > @end
      length, label = @bytes.unpack("N2", offset: @cursor)
      offset = @cursor + 8
      advance(offset + length)
      raise Error, "Truncated FDT node." if @cursor + (@stack.size + 1) * 4 > @end
      raise Error, "Exceeded max_properties." if (@properties += 1) > @limits["max_properties"]
      raise Error, "Invalid FDT property offset." unless @strings + label < @string_end
      name = @names[label] ||= text(@strings + label, @string_end)
      path = owner["path"]
      raise Error, "Empty or duplicate FDT property." if name.empty? || @props[path].key?(name)
      charge(256 + name.length * 2 + [length, 256].min * 2)
      raw = @bytes.byteslice(offset, length)
      strings = strings_for(path, name, raw) if STRINGS.include?(name) || path == "/aliases"
      cells = [raw.unpack1("N")] if CELLS.include?(name) && length == 4
      value = { "name" => name, "offset" => offset, "bytes" => length, "hex" => raw.byteslice(0, 256).unpack1("H*"),
        "truncated" => length > 256, "derived" => { "confidence" => "derived", "strings" => strings, "cells" => cells, "reg" => nil } }
      @props[path][name] = value
      owner["properties"] << value
    end

    def strings_for(path, name, raw)
      charge(raw.bytesize * 4)
      return unless raw.end_with?("\0") && raw.match?(/\A[\x00 -~]+\z/)
      count = raw.count("\0")
      charge(count * 32)
      single = path == "/aliases" || (path == "/" && name == "model") || (path == "/chosen" && %w[bootargs stdout-path].include?(name))
      charge(raw.bytesize * 2 + count * 3 + 2) if (single && count == 1) || (path == "/" && name == "compatible")
      raw.split("\0", -1).tap(&:pop)
    end

    def incomplete(path, message)
      charge(path.length * 2 + 256)
      @limitations << message
      @partial = true
    end

    def handles(path)
      invalid = false
      values = HANDLES.filter_map do |key|
        next unless @props[path][key]
        cell = @props[path].dig(key, "derived", "cells", 0)
        unless cell
          invalid = true
          incomplete(path, "#{key} at #{path} is not a single cell; this node's reference identity remains unresolved.")
        end
        cell
      end
      if values.uniq.size > 1
        invalid = true
        incomplete(path, "phandle at #{path} conflicts with linux,phandle (0x#{values.first.to_s(16)} vs 0x#{values.last.to_s(16)}); references to either value are unresolved.")
      end
      values.each do |handle|
        next if handle.zero? || handle == 0xffffffff
        existing = @handles[handle]
        if !invalid && existing && existing != path
          charge((existing.length + path.length) * 2 + 256)
          @limitations << "phandle 0x#{handle.to_s(16)} is declared by both #{existing} and #{path}; references to it are unresolved."
        end
        @handles[handle] = invalid || (@handles.key?(handle) && existing != path) ? nil : path
      end
    end

    def registers(path, parent, reg)
      address, size = { "#address-cells" => 2, "#size-cells" => 1 }.map do |key, default|
        @props[parent].key?(key) ? @props[parent].dig(key, "derived", "cells", 0) : default
      end
      stride = (address.to_i + size.to_i) * 4
      unless address && size && address <= 4 && size <= 4 && stride.positive? && reg["bytes"] % stride == 0
        return incomplete(path, "reg at #{path} was not decoded: unsupported or malformed parent cell sizes or tuple length.")
      end
      count = reg["bytes"] / stride
      charge(count * 160)
      reg["derived"]["reg"] = Array.new(count) do |i|
        at = reg["offset"] + i * stride
        { "address" => cells(at, address), "size" => cells(at + address * 4, size) }
      end
    end

    def cells(at, count)
      return if count.zero?
      value = @bytes.unpack("N#{count}", offset: at).reduce(0) { |sum, cell| sum << 32 | cell }
      "0x#{value.to_s(16)}"
    end

    def references
      @nodes.flat_map do |node|
        node["properties"].filter_map do |prop|
          next unless REFERENCES.include?(prop["name"])
          handle = prop.dig("derived", "cells", 0)
          next unless handle
          target = @handles[handle]
          charge(256 + (node["path"].length + prop["name"].length + target.to_s.length) * 2)
          { "source" => node["path"], "property" => prop["name"], "phandle" => handle, "target" => target, "confidence" => "derived" }
        end
      end
    end

    def single(path, key)
      strings = @props.dig(path, key, "derived", "strings")
      strings.first if strings&.size == 1
    end

    def summary
      aliases = @props.fetch("/aliases", {}).keys.map { |key| { "name" => key, "path" => single("/aliases", key) } }
      { "confidence" => "derived", "compatible" => @props.dig("/", "compatible", "derived", "strings"),
        "model" => single("/", "model"), "bootargs" => single("/chosen", "bootargs"),
        "stdout_path" => single("/chosen", "stdout-path"), "aliases" => aliases }
    end
  end
end
