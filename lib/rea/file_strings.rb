module Rea
  class FileStrings
    PROVIDER = { "id" => "file-strings", "name" => "REA file strings", "version" => "1" }.freeze
    LIMITATIONS = [
      "Strings are runs of printable characters, not parsed structure; a run can join unrelated fields or be coincidental bytes.",
      "UTF-16 strings are reported only when every code unit is a printable Latin-1 character. With both UTF-16 byte orders selected, the same bytes can appear once in each order, shifted by one byte.",
      "A value holds at most 256 characters; length and byte_length describe the whole string.",
      "The file-wide hash covers the entire file; strings cover only the selected window."
    ].freeze
    PATTERNS = {
      "utf-8" => /[\t\x20-\x7e\u00a0-\ufffd\u{10000}-\u{10ffff}]+/u,
      "utf-16le" => /(?:[\t\x20-\x7e\xa0-\xff]\x00)+/n,
      "utf-16be" => /(?:\x00[\t\x20-\x7e\xa0-\xff])+/n
    }.freeze
    ENCODINGS = PATTERNS.keys.freeze
    MAX_ROWS = 32_768
    # Only carry a prefix that could still become a legal code point. An
    # overlong encoding, surrogate, or value above U+10FFFF already ends a run.
    INCOMPLETE_UTF8 = /(?:
      [\xc2-\xf4] |
      \xe0[\xa0-\xbf] | [\xe1-\xec\xee-\xef][\x80-\xbf] | \xed[\x80-\x9f] |
      (?:\xf0[\x90-\xbf] | [\xf1-\xf3][\x80-\xbf] | \xf4[\x80-\x8f])[\x80-\xbf]?
    )\z/nx

    def self.call(path, min_length: 4, encodings: ENCODINGS.first(2), offset: 0, length: nil)
      absolute = Rea.path(path)
      state = Entropy.snapshot(File.stat(absolute))
      File.open(absolute, File::RDONLY | File::NONBLOCK | File::NOFOLLOW) do |io|
        raise Error, "File changed before reading." unless Entropy.snapshot(io.stat) == state
        scanner = new(min_length, encodings, offset, length, io.size)
        report = scanner.scan(io.binmode, absolute)
        unless state == Entropy.snapshot(io.stat) && state == Entropy.snapshot(File.stat(absolute))
          raise Error, "File changed while reading."
        end
        subject = Evidence.subject(absolute, report.dig("artifact", "sha256"), "file")
        params = { "path" => absolute, "min_length" => min_length, "encodings" => encodings, "offset" => offset, "length" => length }.compact
        Evidence.create(subject, "inspect_file_strings", report, parameters: params, provider: PROVIDER,
          confidence: "observed", limitations: report["limitations"], caller_input_path: path,
          locations: [{ "kind" => "artifact-path", "path" => absolute }])
      end
    end

    def initialize(minimum, encodings, offset, length, size)
      raise Error, "Use 1–4096 characters." unless minimum.is_a?(Integer) && minimum.between?(1, 4096)
      unless encodings.is_a?(Array) && encodings.any? && encodings.uniq == encodings && (encodings - ENCODINGS).empty?
        raise Error, "Choose distinct encodings from #{ENCODINGS.join(", ")}."
      end
      raise Error, "Offset outside file." unless offset.is_a?(Integer) && offset.between?(0, size)
      length = size - offset if length.nil?
      raise Error, "Window outside file." unless length.is_a?(Integer) && length.between?(0, size - offset)
      @offset, @finish, @size = offset, offset + length, size
      @minimum, @encodings = minimum, encodings
      @strings = []
      @pending = {}
      @carry = "".b
      @counts = Hash.new(0)
    end

    def scan(io, path)
      digest = Digest::SHA256.new
      while io.pos < @size
        block = io.read([65_536, @size - io.pos].min) || raise(Error, "Unexpected end of file.")
        digest.update(block)
        start = io.pos - block.bytesize
        left, right = [@offset, start].max, [@finish, io.pos].min
        next unless left < right
        bytes = block.byteslice(left - start, right - left)
        @encodings.each { |encoding| consume(encoding, bytes, left, right) }
        @last = bytes.byteslice(-1, 1)
      end
      raise Error, "Unexpected end of file." unless io.pos == @size
      @pending.each_value { |run| emit(run) }
      limits = LIMITATIONS.dup
      limits << "The file reports a size of 0, so no bytes were read. Generated files such as Linux /proc entries can report 0 while holding content; this result does not show that the file is empty." if @size.zero?
      {
        "artifact" => { "path" => path, "bytes" => @size, "sha256" => digest.hexdigest },
        "window" => { "offset" => @offset, "length" => @finish - @offset }, "min_length" => @minimum,
        "encodings" => @encodings, "encoding_counts" => @encodings.map { |e| { "encoding" => e, "count" => @counts[e] } },
        "strings" => @strings.sort_by! { |row| [row["offset"], ENCODINGS.index(row["encoding"])] }, "limitations" => limits
      }
    end

    private

    # Keep only the incomplete character and a bounded preview between chunks.
    def consume(encoding, bytes, left, right)
      utf8 = encoding == "utf-8"
      tail = utf8 ? 3 : 1
      previous = @pending.delete(encoding)
      carry = utf8 ? @carry : @last
      if carry && !carry.empty?
        left -= carry.bytesize
        bytes = carry + bytes
      end
      if utf8
        @leading ||= 0
        if left == @offset + @leading && @leading < 3
          @leading = [3, @leading + bytes[/\A[\x80-\xbf]{0,3}/n].bytesize].min
        end
        @carry = bytes[INCOMPLETE_UTF8] || "".b
        bytes = bytes.byteslice(0, bytes.bytesize - @carry.bytesize).force_encoding("UTF-8")
        bytes.scrub! { |bad| "\0" * bad.bytesize }
      end
      bytes.scan(PATTERNS.fetch(encoding)) do |text|
        offset = left + Regexp.last_match.bytebegin(0)
        unless previous && previous["offset"] + previous["byte_length"] == offset
          emit(previous) if previous
          previous = { "offset" => offset, "byte_length" => 0, "encoding" => encoding, "length" => 0, "value" => +"" }
        end
        previous["byte_length"] += text.bytesize
        previous["length"] += utf8 ? text.length : text.bytesize / 2
        space = 256 - previous["value"].length
        if space.positive?
          previous["value"] << (utf8 ? text[0, space] : text.byteslice(0, 2 * space).encode("UTF-8", encoding))
        end
      end
      return unless previous
      if previous["offset"] + previous["byte_length"] >= right - tail
        @pending[encoding] = previous
      else
        emit(previous)
      end
    end

    def emit(row)
      return if row["length"] < @minimum
      raise Error, "Over 32,768 strings. Request a smaller window or raise min_length." if @strings.length >= MAX_ROWS
      utf8 = row["encoding"] == "utf-8"
      first = @offset.positive? && row["offset"] <= @offset + (utf8 ? @leading : 1)
      last = @finish < @size && row["offset"] + row["byte_length"] >= @finish - (utf8 ? @carry.bytesize : 1)
      row["value_truncated"] = true if row["length"] > 256
      row["window_edge"] = first && last ? "both" : first ? "start" : "end" if first || last
      @counts[row["encoding"]] += 1
      @strings << row
    end
  end
end
