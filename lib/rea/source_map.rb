require "strscan"

module Rea
  # Decode each Base64-VLQ segment once. Only retain positions tied for the
  # greatest generated coordinate at or before the requested point.
  class SourceMap
    BASE64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/".bytes.each_with_index.to_h.freeze
    LIMITS = { "map_bytes" => 8 << 20, "output_bytes" => 32 << 20, "decoded_rows" => 262_144,
      "decoded_segments" => 262_144, "decoded_records" => 262_144, "section_depth" => 64 }.freeze
    ENDING = /\r\n?|[\n\u2028\u2029]/
    attr_reader :map_limit

    def initialize(args)
      @position = args.fetch("generated_position")
      @target = position(@position, 1)
      limits = args.fetch("source_map_limits", {})
      unless limits.is_a?(Hash) && limits.all? { |k, v| LIMITS.key?(k) && v.is_a?(Integer) && v.between?(1, LIMITS[k]) }
        raise Error, "Source map limits must be positive and within the Ruby maximums."
      end
      @remaining = LIMITS.merge(limits)
      @map_limit = @remaining["map_bytes"]
      @matched, @segments, @base = nil, [], 0
    end

    def trace(script, text, url)
      @url = url
      raise Error, "Supply an absolute source map URL." unless URI.parse(url).absolute?
      generated = offset(script, *@target)
      raise Error, "Generated position outside the selected script." unless generated
      root = Rea.json(text)
      visit(root, 1, 0, [])
      matches = @segments.map do |segment|
        row = match(*segment)
        charge("output_bytes", JSON.generate(row).bytesize + 1)
        row
      end
      lookup = { "requested" => @position, "matched_generated_position" => @matched && { "line" => @matched[0], "column" => @matched[1] },
        "semantics" => "greatest generated position <= requested, across lines; all equal-position segments",
        "location_units" => "one-based lines; zero-based UTF-16 columns" }
      { "url_context" => url, "engine" => Evidence::PROVIDER.slice("id", "version"),
        "runtime" => { "id" => "ruby", "version" => RUBY_VERSION },
        "format" => root.key?("sections") ? "indexed" : "regular", "reported_file" => root["file"],
        "lookup" => lookup, "matches" => matches, "diagnostics" => [], "generated_offset" => generated,
        "source_authenticity" => "unknown", "execution" => "unknown",
        "limitations" => ["The map and URL context were supplied by the caller. Source names use Ruby URI resolution."] }
    rescue URI::Error
      raise Error, "Invalid source map URL."
    end

    private

    def charge(key, count = 1)
      raise Error, "Source map exceeds #{key}." if (@remaining[key] -= count).negative?
    end

    def position(point, minimum)
      unless point.is_a?(Hash) && point.keys.sort == %w[column line] &&
          point["line"].is_a?(Integer) && point["line"] >= minimum && point["column"].is_a?(Integer) && point["column"] >= 0
        raise Error, "Invalid line or column."
      end
      point.values_at("line", "column")
    end

    def offset(text, line, col)
      cursor = StringScanner.new(text)
      (line - 1).times do
        return unless cursor.skip_until(ENDING)
      end
      start = cursor.pos
      row = cursor.scan(/[^\r\n\u2028\u2029]*/)
      return if row.encode("UTF-16LE").bytesize / 2 < col
      text.byteslice(0, start).encode("UTF-16LE").bytesize / 2 + col
    end

    def visit(map, line, column, path)
      raise Error, "Expected a version 3 source map." unless map.is_a?(Hash) && map["version"] == 3
      raise Error, "Source map exceeds section_depth." if path.size > @remaining["section_depth"]
      charge("decoded_records")
      if map.key?("sections")
        sections = map.fetch("sections")
        raise Error, "Invalid indexed map." unless sections.is_a?(Array) && !map.key?("mappings")
        previous = nil
        sections.each_with_index do |section, i|
          raise Error, "Only inline sections are supported." unless section.is_a?(Hash) && section.keys.sort == %w[map offset]
          delta = position(section["offset"], 0)
          raise Error, "Section offsets must increase." if previous && (delta <=> previous) <= 0
          previous = delta
          visit(section["map"], line + delta[0], delta[1] + (delta[0].zero? ? column : 0), path + [i])
        end
      else
        leaf(map, line, column, path)
      end
    end

    def leaf(map, line, column, path)
      names, sources = map.fetch("names", []), map.fetch("sources")
      contents = map["sourcesContent"] || []
      ignored = map["ignoreList"] || map["x_google_ignoreList"] || []
      unless names.is_a?(Array) && names.all?(String) && map["mappings"].is_a?(String) &&
          (map["sourceRoot"].nil? || map["sourceRoot"].is_a?(String)) &&
          [sources, contents].all? { |list| list.is_a?(Array) && list.all? { |s| s.nil? || s.is_a?(String) } } &&
          ignored.is_a?(Array) && ignored.all? { |i| i.is_a?(Integer) && i.between?(0, sources.size - 1) }
        raise Error, "Invalid source declarations."
      end
      charge("decoded_records", sources.size + names.size + contents.size)
      leaf = [map, path, @base, ignored.to_set]
      state = [0, 0, 0, 0, 0]
      mappings = map["mappings"]
      rows = mappings.count(";") + 1
      charge("decoded_rows", rows)
      charge("decoded_records", rows)
      mappings.split(";", -1).each_with_index do |row, i|
        next if row.empty?
        state[0] = 0
        segments = row.count(",") + 1
        charge("decoded_segments", segments)
        charge("decoded_records", segments)
        row.split(",", -1).each do |encoded|
          count = decode(encoded, state)
          if (count > 1 && state[1] >= sources.length) || (count == 5 && state[4] >= names.length)
            raise Error, "Source map references an absent source or name."
          end
          point = [line + i, state[0] + (i.zero? ? column : 0)]
          next if (point <=> @target).positive? || (@matched && (point <=> @matched).negative?)
          @segments.clear if point != @matched
          @matched = point
          @segments << [leaf, state.take(count)]
        end
      end
      @base += sources.size
    end

    def decode(encoded, state)
      n = value = shift = 0
      encoded.each_byte do |byte|
        digit = BASE64[byte]
        raise Error, "Invalid VLQ segment." unless digit && n < 5 && shift <= 30
        value |= (digit & 31) << shift
        shift += 5
        next if digit >= 32
        state[n] += value.odd? ? -(value >> 1) : value >> 1
        raise Error, "Invalid source map coordinate." unless state[n].between?(0, 2**31 - 1)
        n += 1
        value = shift = 0
      end
      raise Error, "Incomplete VLQ segment." unless shift.zero? && [1, 4, 5].include?(n)
      n
    end

    def match(leaf, segment)
      return { "state" => "generated-only" } if segment.size == 1
      map, path, base, ignored = leaf
      _, index, line, col, name = segment
      source, root = map["sources"][index], map["sourceRoot"]
      text = map.dig("sourcesContent", index)
      if text
        raise Error, "Source map exceeds output_bytes." if text.bytesize > @remaining["output_bytes"]
        at = offset(text, line + 1, col)
        state = at ? "verified-in-embedded-text" : "outside-embedded-text"
        content = { "state" => "embedded", "text" => text, "utf8_sha256" => Digest::SHA256.hexdigest(text),
          "utf8_bytes" => text.bytesize, "representation" => "UTF-8 encoding of decoded sourcesContent text" }
      else
        state = "content-unavailable"
        content = { "state" => "unavailable", "reason" => "sourcesContent-not-retained" }
      end
      { "state" => "mapped", "flattened_source_index" => base + index, "section_path" => path, "source_index" => index,
        "reported_source" => source, "reported_source_root" => root, "resolved_url" => resolve(root, source),
        "ignored" => ignored.include?(index), "content" => content, "name" => name && map["names"][name],
        "original_position" => { "line" => line + 1, "column" => col, "offset" => at, "content_position" => state } }
    end

    def resolve(root, source)
      return unless source
      prefix = root.to_s
      prefix += "/" unless prefix.empty? || prefix.end_with?("/")
      URI.join(@url, (prefix + source).gsub(" ", "%20")).to_s
    rescue URI::Error
      nil
    end
  end
end
