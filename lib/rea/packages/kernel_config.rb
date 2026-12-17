module Rea
  module Packages
    class KernelConfig < Reader
      NAME = "REA kernel build config parser"
      FILE_BYTES = [64 << 20, 512 << 20, 64].freeze
      TRUST = "target-derived-untrusted"
      CODECS = { "gzip" => "\x1f\x8b".b, "bzip2" => "BZh", "xz" => "\xfd7zXZ\0".b, "lzma" => "]\0\0",
        "lzo" => "\x89LZ".b, "lz4" => "\x02!L\x18".b, "zstd" => "\x28\xb5\x2f\xfd".b }.freeze
      LIMITATIONS = [
        "This workflow does not execute the image or boot the kernel.",
        "Banner text and configuration values are target-derived and untrusted.",
        "A config is accepted only when IKCFG_ST is immediately followed by a gzip member that inflates to config text and is immediately followed by IKCFG_ED. An IKCFG_ST string without gzip magic is not a config. A framed member that does not decode, fails its trailer check, or fails the config grammar is malformed, not absent.",
        "An absent banner or config describes only the bytes that were searched; a kernel built without CONFIG_IKCONFIG carries no embedded config.",
        "Only a gzip payload inside an x86 bzImage setup header is inflated. Other codecs are named and left compressed."
      ].freeze

      def parse(bytes)
        require "zlib"
        require "stringio"
        @args["max_file_bytes"] ||= FILE_BYTES.first
        @args["max_entries"] = limit("max_entries", 16_384, 65_536)
        @args["max_config_bytes"] = limit("max_config_bytes", 4 << 20, 32 << 20, 64)
        @args["max_payload_bytes"] = limit("max_payload_bytes", 128 << 20, 512 << 20, 64)
        @args["offset"] = limit("offset", 0, 65_536, 0)
        @args["limit"] = limit("limit", 256, 4096)
        if @args.key?("name") && !string(@args["name"])&.match?(/\ACONFIG_[0-9A-Za-z_]+\z/)
          raise Error, "Invalid kernel config name."
        end
        @ranges = []
        @space = "file"
        @subject_format = bytes.start_with?("\x7fELF") ? "elf" : "file"
        @payload = { "container" => "file", "codec" => nil, "status" => "uncompressed",
          "offset" => nil, "bytes" => nil, "inflated_bytes" => nil }
        @config = { "status" => "absent", "reason" => nil, "marker" => nil, "end_marker" => nil, "gzip" => nil,
          "sha256" => nil, "option_count" => 0, "matched_count" => 0, "offset" => @args["offset"], "limit" => @args["limit"],
          "name" => @args["name"], "entries" => [] }
        @banner = { "status" => "absent", "text" => nil, "version" => nil, "builder" => nil, "compiler" => nil,
          "location" => nil, "trust" => TRUST }
        data = @subject_format == "elf" ? bytes : payload(bytes)
        if data
          banner(data)
          config(data)
          @status = { "malformed" => "unknown", "incomplete" => "partial" }.fetch(@config["status"], "complete")
          if @space == "file"
            [@banner["location"], *@config.values_at("marker", "gzip", "end_marker")].compact.each do |loc|
              @ranges << loc.values_at("offset", "bytes")
            end
          end
        end
        { "format" => @subject_format, "payload" => @payload, "next_probe" => @probe, "banner" => @banner, "config" => @config,
          "coverage" => { "status" => @status, "examined_bytes" => data&.bytesize || 0, "examined_entries" => @config["option_count"] } }
      end

      private

      def close_search(status, reason, message)
        unsupported = status == "unsupported"
        @payload["status"] = status
        @status = unsupported ? status : "unknown"
        @config.merge!("status" => unsupported ? status : "incomplete", "reason" => reason)
        @banner["status"] = "unknown"
        @limitations << "#{message} The banner and embedded config were not searched and are not reported as absent."
        if unsupported
          @probe = { "operation" => "external_decompression",
            "rationale" => "Decompress this #{@payload['codec'] || 'unrecognized'} payload with an external utility into a separate file, then call inspect_kernel_build_config on that file. REA inflates only a gzip payload inside an x86 bzImage." }
        end
        nil
      end

      def payload(bytes)
        bz = bytes.byteslice(0x202, 4) == "HdrS"
        offset, length = 0, bytes.bytesize
        if bz
          @payload["container"] = "bzimage"
          if length < 0x250 || bytes.unpack1("v", offset: 0x206) < 0x208 || bytes.unpack1("V", offset: 0x24c).zero?
            return close_search("unavailable", "setup_header_payload_unavailable", "The x86 setup header does not carry a usable payload_offset and payload_length (boot protocol 2.08 or later).")
          end
          sectors = bytes.getbyte(0x1f1)
          offset, length = bytes.unpack("V2", offset: 0x248)
          offset += ((sectors.zero? ? 4 : sectors) + 1) * 512
          if offset + length > bytes.bytesize
            return close_search("truncated", "payload_truncated", "The bzImage payload declared by the setup header extends past the file.")
          end
        end
        body = bytes.byteslice(offset, length)
        codec = CODECS.find { |_, magic| body.start_with?(magic) }&.first
        return bytes unless bz || codec
        @payload.merge!("offset" => offset, "bytes" => length, "codec" => codec)
        @ranges << [offset, length]
        unless bz && codec == "gzip"
          message = bz ? "The bzImage payload codec is #{codec || 'not recognized'} and was not inflated." :
            "This file starts with a #{codec} stream and has no x86 setup header. It was not inflated."
          return close_search("unsupported", codec ? "payload_codec_unsupported" : "unrecognized_payload_codec", message)
        end
        data, = inflate(body, @args["max_payload_bytes"], "max_payload_bytes")
        @payload.merge!("status" => "inflated", "inflated_bytes" => data.bytesize)
        @space = "inflated_payload"
        @limitations << "Banner and config locations with space inflated_payload are offsets in the inflated bzImage payload, not file offsets."
        data
      rescue Zlib::Error => e
        if e.message.match?(/unexpected end|footer is not found|end of file/)
          close_search("truncated", "payload_truncated", "The bzImage gzip payload ends before its gzip member does.")
        else
          close_search("malformed", "payload_gzip_invalid", "The bzImage gzip payload is not a valid gzip member or fails its CRC-32 or ISIZE check.")
        end
      end

      def inflate(bytes, maximum, label)
        stream = StringIO.new(bytes)
        Zlib::GzipReader.wrap(stream) do |gzip|
          result = gzip.read(maximum + 1) || "".b
          raise Error, "Exceeded #{label}." if result.bytesize > maximum
          return result, stream.pos - gzip.unused.to_s.bytesize
        end
      end

      def location(offset, size) = { "space" => @space, "offset" => offset, "bytes" => size }

      def banner(data)
        start = 0
        while (at = data.index("Linux version ", start))
          stop = data.index(/[^ -~]/, at)
          break unless stop
          start = stop + 1
          next unless [0, 10].include?(data.getbyte(stop))
          base = [at, stop - 512].max
          match = /Linux version (\d[0-9A-Za-z.+_~-]*).*/.match(data.byteslice(base, stop - base))
          next unless match
          text = match[0]
          rest = text.delete_prefix("Linux version #{match[1]}")
          builder = rest[/\A \(([^)]*)\)/, 1]
          rest = rest.delete_prefix(" (#{builder})") if builder
          compiler = rest[/\A \((.+)\)(?: #|\z)/, 1]
          if @banner["text"]
            prefix = @banner["text"].rpartition(") #").first
            next unless text.start_with?("#{prefix}) #")
          end
          @banner.merge!("status" => "present", "text" => text, "version" => match[1],
            "builder" => builder == "" ? nil : builder, "compiler" => compiler, "location" => location(base + match.begin(0), text.bytesize))
          return unless text.include?(") # ") || text.end_with?(" ")
        end
      end

      def config(data)
        at = candidates = 0
        budget = maximum = @args["max_config_bytes"]
        budget *= 4
        malformed = nil
        truncated = false
        while (marker = data.index("IKCFG_ST\x1f\x8b".b, at))
          at = marker + 8
          if (candidates += 1) > 16 || budget.zero?
            @limitations << "The config search stopped after 16 IKCFG_ST gzip candidates or 4 times max_config_bytes of inflated output without accepting a config. Candidates after that point were not inflated, so the config is incomplete and is not reported as absent."
            return @config.merge!("status" => "incomplete", "reason" => "config_search_exhausted")
          end
          cap = [maximum, budget].min
          chunk = data.byteslice(at, [cap * 2 + 65_536, 1 << 20].max)
          begin
            text, length = inflate(chunk, cap, "max_config_bytes")
            budget -= text.bytesize
            ending = data.byteslice(at + length, 8)
            truncated ||= ending.bytesize < 8 && "IKCFG_ED".start_with?(ending)
            next unless ending == "IKCFG_ED"
            entries = options(text)
            failure = "config_text_invalid"
          rescue Zlib::Error
            closing = data.index("IKCFG_ED", at)
            unless closing
              truncated = true
              break
            end
            length = closing - at
            entries = nil
            failure = "config_gzip_invalid"
          end
          positions = { "marker" => location(marker, 8), "end_marker" => location(at + length, 8), "gzip" => location(at, length) }
          if entries
            matches = @args["name"] ? entries.select { |item| item["name"] == @args["name"] } : entries
            return @config.merge!(positions, "status" => "present", "sha256" => Digest::SHA256.hexdigest(text),
              "option_count" => entries.size, "matched_count" => matches.size, "entries" => matches.slice(@args["offset"], @args["limit"]) || [])
          end
          malformed ||= positions.merge("status" => "malformed", "reason" => failure)
        end
        if malformed
          @config.merge!(malformed)
          reason = malformed["reason"] == "config_gzip_invalid" ? "does not decode or fails its CRC-32 or ISIZE check" : "inflates to text that is not a .config"
          @limitations << "An IKCFG_ST gzip member framed by IKCFG_ED #{reason}. The embedded config is unreadable and is not reported as absent."
        elsif truncated
          @config.merge!("status" => "incomplete", "reason" => "config_gzip_truncated")
          @limitations << "An IKCFG_ST gzip candidate has incomplete framing in the searched bytes."
        end
      end

      def options(text)
        text.force_encoding("UTF-8")
        return unless text.valid_encoding? && !text.match?(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/)
        entries = []
        text.delete_prefix("\uFEFF").each_line(chomp: true) do |line|
          case line
          when /\A# (CONFIG_[a-zA-Z0-9_]+) is not set\z/
            name, kind, value = $1, "not_set", nil
          when /\A#/, /\A[ \t]*\z/
            next
          when /\A(CONFIG_[a-zA-Z0-9_]+)=(.*)\z/
            name, value = $1, $2
            case value
            when "m", "y" then kind = value
            when /\A(?:-(?:0|[1-9]\d*)|(?:0[xX])?\h+)\z/ then kind = "number"
            when /\A"((?:[^"\\\r]|\\["\\])*)"\z/
              kind, value = "string", $1.gsub(/\\(["\\])/, '\1')
            else return
            end
          else return
          end
          raise Error, "Exceeded max_entries." if entries.size >= @args["max_entries"]
          entries << { "name" => name, "kind" => kind, "value" => value, "trust" => TRUST }
        end
        entries unless entries.empty?
      end
    end
  end
end
