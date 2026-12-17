require "base64"
require "time"

module Rea
  class Plist
    MAX_INPUT = 4 << 20
    MAX_VALUES = 65_536
    MAX_DEPTH = 48
    BUNDLE = { "identifier" => "Identifier", "executable" => "Executable", "name" => "Name",
               "version" => "Version", "short_version" => "ShortVersionString" }.freeze
    ROLES = %w[CPTemplateApplicationSceneSessionRoleApplication CPTemplateApplicationDashboardSceneSessionRoleApplication
               CPTemplateApplicationInstrumentClusterSceneSessionRoleApplication].freeze

    def self.call(path, expected_sha256: nil)
      source = Rea.path(path)
      if File.directory?(source)
        raise Error, "Select a plist file directly for an active directory." if expected_sha256
        raise Error, "Choose a .app directory." unless source.end_with?(".app") && !File.symlink?(source)
        contents = File.join(source, "Contents")
        raise Error, "Linked bundle resources are unsupported." if File.symlink?(contents)
        source = File.join(File.directory?(contents) ? contents : source, "Info.plist")
      end
      raise Error, "Linked plist files are unsupported." if File.symlink?(source)
      bytes = Rea.read(source, limit: MAX_INPUT)
      sha = Digest::SHA256.hexdigest(bytes)
      raise Error, "Target changed since open_binary." if expected_sha256 && expected_sha256 != sha
      result = new(bytes).parse
      result.merge!("source_path" => source, "source_sha256" => sha, "provenance" => [])
      record = Evidence.create(Evidence.subject(source, sha, "plist"), "inspect_plist", result,
        parameters: expected_sha256 ? {} : { "input_path" => path }, confidence: "observed",
        limitations: result["limitations"], locations: [{ "kind" => "artifact-path", "path" => source }])
      record["caller_input_path"] = path unless expected_sha256
      record
    end

    def initialize(bytes)
      @bytes = bytes
      @remaining = MAX_VALUES
      @expanded = 8 << 20
      @large = 0
    end

    def parse
      binary = @bytes.start_with?("bplist00")
      value = binary ? read_binary : read_xml
      fields = value.is_a?(Hash) ? value : {}
      limitations = []
      if @large.positive?
        limitations << %Q[#{@large} integer value(s) exceed the exact range of a JSON number and are reported as { "$plist_type": "integer", "decimal": "<exact digits>" }.]
      end
      { "format" => binary ? "binary" : "xml", "value" => value, "limitations" => limitations,
        "bundle" => BUNDLE.transform_values { |name| text(fields["CFBundle#{name}"]) }, "carplay" => carplay(fields) }
    rescue EncodingError, ArgumentError, RangeError, TypeError
      raise Error, "Malformed plist."
    end

    private

    def admit(depth)
      @remaining -= 1
      raise Error, "Plist nesting or value limit exceeded." if depth > MAX_DEPTH || @remaining.negative?
    end

    def read_xml
      require "nokogiri"
      xml = @bytes.force_encoding("UTF-8")
      raise Error, "Expected UTF-8 plist XML." unless xml.valid_encoding? && !xml.include?("\0")
      xml = xml.sub(/<!DOCTYPE\s+plist\s+PUBLIC\s+"-\/\/Apple\/\/DTD PLIST 1\.0\/\/EN"\s+"https?:\/\/www\.apple\.com\/DTDs\/PropertyList-1\.0\.dtd"\s*>/, "")
      raise Error, "Custom DTDs and entities are unsupported." if xml.match?(/<!(DOCTYPE|ENTITY)/i)
      raise Error, "Too many XML nodes." if xml.count("<") > MAX_VALUES * 2 + 4
      root = Nokogiri::XML(xml, nil, "UTF-8") { |cfg| cfg.strict.nonet }.root
      raise Error, "Expected one plist value." unless root&.name == "plist" && root.element_children.one?
      element(root.element_children.first, 1)
    rescue Nokogiri::XML::SyntaxError
      raise Error, "Malformed plist XML."
    end

    def element(node, depth)
      admit(depth)
      children = node.element_children
      case node.name
      when "dict"
        raise Error, "Unpaired plist key." unless children.size.even?
        return children.each_slice(2).to_h do |key, child|
          raise Error, "Malformed plist key." unless key.name == "key" && key.element_children.empty?
          [key.text, element(child, depth + 1)]
        end.tap { |hash| raise Error, "Duplicate plist key." unless hash.size * 2 == children.size }
      when "array" then return children.map { |child| element(child, depth + 1) }
      end
      raise Error, "Nested scalar." if children.any?
      value = node.text
      case node.name
      when "string" then value
      when "true", "false"
        raise Error, "Invalid boolean." unless value.strip.empty?
        node.name == "true"
      when "data" then data(Base64.strict_decode64(value.delete(" \r\n\t")))
      when "date"
        raise Error, "Invalid date." unless value.size <= 64 && value.strip.end_with?("Z")
        date(Time.iso8601(value.strip))
      when "real"
        raise Error, "Invalid real." if value.size > 128
        real(Float(value))
      when "integer"
        raise Error, "Invalid integer." unless /\A[+-]?\d{1,39}\z/.match?(value.strip)
        integer(Integer(value, 10))
      else raise Error, "Unsupported plist value."
      end
    end

    # Decode primitive bplist00 records only. References are expanded under both
    # byte and node limits, even when many paths share the same underlying object.
    def read_binary
      raise Error, "Missing plist trailer." if @bytes.bytesize < 41
      width, @ref, count, root, table = @bytes.unpack("@#{@bytes.bytesize - 26}CCQ>3")
      unless [width, @ref].all? { |n| n.between?(1, 8) } && count.between?(1, MAX_VALUES) &&
          table > 8 && table + count * width == @bytes.bytesize - 32
        raise Error, "Invalid plist table."
      end
      @offsets = Array.new(count) { |i| uint(@bytes.byteslice(table + i * width, width)) }
      raise Error, "Invalid plist offsets." unless @offsets.min >= 8 && @offsets.max < table && @offsets.uniq.size == count
      @ends = (@offsets.sort << table).each_cons(2).to_h
      object(root, 1)
    end

    def uint(bytes)
      bytes.each_byte.reduce(0) { |n, byte| (n << 8) | byte }
    end

    def object(index, depth)
      admit(depth)
      position = @offsets[index]
      raise Error, "Invalid plist reference." unless position
      ending = @ends.fetch(position)
      read = lambda do |size|
        @expanded -= size
        raise Error, "Truncated or excessive plist data." if position + size > ending || @expanded.negative?
        chunk = @bytes.byteslice(position, size)
        position += size
        chunk
      end
      marker = uint(read.call(1))
      kind, length = marker.divmod(16)
      case marker
      when 8, 9 then return marker == 9
      when 0x10..0x14
        bytes = read.call(1 << length)
        n = uint(bytes)
        n -= 1 << (8 * bytes.size) if length >= 3 && bytes.getbyte(0) >= 128
        return integer(n)
      when 0x22 then return real(read.call(4).unpack1("g"))
      when 0x23 then return real(read.call(8).unpack1("G"))
      when 0x33 then return date(Time.at(978_307_200 + read.call(8).unpack1("G")))
      end
      if length == 15
        size = uint(read.call(1)) - 16
        raise Error, "Invalid plist length." unless size.between?(0, 3)
        length = uint(read.call(1 << size))
      end
      case kind
      when 4 then data(read.call(length))
      when 5 then read.call(length).force_encoding("US-ASCII").encode("UTF-8")
      when 6 then read.call(2 * length).force_encoding("UTF-16BE").encode("UTF-8")
      when 10, 13
        count = kind == 10 ? length : 2 * length
        raise Error, "Too many plist values." if count > @remaining
        values = Array.new(count) { object(uint(read.call(@ref)), depth + 1) }
        return values if kind == 10
        keys = values.shift(length)
        raise Error, "Invalid dictionary keys." unless keys.all?(String) && keys.uniq.size == length
        keys.zip(values).to_h
      else raise Error, "Unsupported binary plist record."
      end
    end

    def integer(number)
      return number if number.abs < 2**53
      @large += 1
      { "$plist_type" => "integer", "decimal" => number.to_s }
    end

    def real(value)
      raise Error, "Non-finite plist number." unless value.finite?
      value
    end

    def date(value)
      raise Error, "Invalid plist date." unless value.utc.year.between?(1, 9999)
      { "$plist_type" => "date", "iso8601" => value.utc.iso8601(3) }
    end

    def data(bytes)
      { "$plist_type" => "data", "base64" => Base64.strict_encode64(bytes) }
    end

    def text(value)
      value if value.is_a?(String)
    end

    def carplay(fields)
      manifest = fields.fetch("UIApplicationSceneManifest", {})
      invalid = !manifest.is_a?(Hash)
      manifest = {} if invalid
      flags = %w[CPSupportsDashboardNavigationScene CPSupportsInstrumentClusterNavigationScene].map do |key|
        value = manifest.fetch(key, false)
        value if !invalid && [true, false].include?(value)
      end
      options = manifest.fetch("CPInstrumentClusterNavigationSceneOptions", {})
      flags << (!invalid && options.is_a?(Hash) ? manifest.key?("CPInstrumentClusterNavigationSceneOptions") : nil)
      configs = manifest.fetch("UISceneConfigurations", {})
      scenes = []
      count = 0
      ROLES.each do |role|
        next unless configs.is_a?(Hash) && configs.key?(role)
        rows = configs[role].is_a?(Array) ? configs[role] : [configs[role]]
        count += rows.size
        rows.first(32 - scenes.size).each do |row|
          row = {} unless row.is_a?(Hash)
          scenes << { "role" => role, "configuration_name" => text(row["UISceneConfigurationName"]),
            "scene_class_name" => text(row["UISceneClassName"]), "delegate_class_name" => text(row["UISceneDelegateClassName"]) }
        end
      end
      declared = count.positive? || flags.include?(true)
      declared = nil if !declared && (flags.include?(nil) || !configs.is_a?(Hash))
      { "declared" => declared, "scenes" => scenes, "scenes_total" => count, "scenes_truncated" => count > scenes.size,
        "supports_dashboard_navigation_scene" => flags[0], "supports_instrument_cluster_navigation_scene" => flags[1],
        "instrument_cluster_navigation_scene_options_declared" => flags[2] }
    end
  end
end
