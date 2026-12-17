module Rea
  module ElfTools
    class Image
      DEBUG_LIMITATIONS = [
        "This workflow does not execute the image, search the filesystem for debug files, or use the network.",
        "Lookup paths are conventional GNU/Linux strings. They are not opened.",
        "The listed lookup paths are the build-id path, <directory>/.debug/<name>, and /usr/lib/debug/<directory>/<name>. A same-directory <directory>/<name> string is not included.",
        "Target-derived file names and lookup paths are untrusted data.",
        "The .gnu_debugdata xz payload is not decoded. Presence, file offset, and stored size are reported.",
        "A missing named section is observed absence only when section names are complete.",
        "GNU build-id absence means the declared note tables had no build-id. It is not proof the image never carried one.",
        "Candidate verification compares this image's debuglink CRC32 and GNU build-id with one caller-selected file. The .gnu_debugaltlink build-id is not that comparison.",
        "Debuglink and debugaltlink names use a byte-preserving Latin1 projection. Their original text encoding is unobserved."
      ].freeze

      def debug_link(candidate_path)
        @codes = ["standing_caveats"]
        @limitations = DEBUG_LIMITATIONS + @name_limitations
        identity = build_id
        if identity["status"] == "conflict"
          caveat("multiple_build_ids", "Multiple distinct GNU build-ids were observed. None is selected as the image build-id.")
        elsif identity["status"] == "unknown"
          @limitations << "A GNU build-id exceeds 256 bytes and was not copied."
        end
        @examined = 0
        link = debug_section("debuglink", "filename" => nil, "crc32_hex" => nil)
        alt = debug_section("debugaltlink", "filename" => nil, "build_id_hex" => nil)
        data = debug_section("debugdata", "xz_magic" => nil)
        paths = lookup_paths(identity["hex"], link.dig("filename", "text"), alt["build_id_hex"])
        candidate, verification = compare(candidate_path, link["crc32_hex"], identity) if candidate_path
        partial = @name_limitations.any? || identity["status"] == "unknown"
        { "debuglink" => link, "debugaltlink" => alt, "debugdata" => data, "build_id" => identity,
          "lookup_paths" => paths, "candidate" => candidate, "verification" => verification,
          "coverage" => { "status" => partial ? "partial" : "complete", "examined_sections" => @examined },
          "limitation_codes" => @codes, "limitations" => @limitations }
      end

      private

      def caveat(code, message)
        @codes << code
        @limitations << message
      end

      def debug_section(kind, row)
        group = @sections.select { |item| item[:name] == ".gnu_#{kind}" }
        @examined += group.size
        row.merge!("status" => @name_limitations.empty? ? "absent" : "unknown", "location" => nil, "reason" => nil)
        return row if group.empty?
        fail_row = lambda do |reason, status = "malformed"|
          row.merge!("status" => status, "reason" => "#{kind}_#{reason}")
        end
        return fail_row.call("duplicate_section") if group.size > 1
        section = group.first
        return fail_row.call("not_file_backed") unless backed?(section)
        row["location"] = location(section[:offset], section[:size])
        return fail_row.call("section_compressed", "unsupported") if section[:compressed]
        body = @bytes.byteslice(section[:offset], section[:size])
        row["status"] = "present"
        if kind == "debugdata"
          row["xz_magic"] = body.start_with?("\xfd7zXZ\0".b)
          return fail_row.call(body.bytesize < 6 ? "truncated" : "not_xz") unless row["xz_magic"]
          return row
        end
        nul = body.index("\0")
        return fail_row.call("unterminated_name") unless nul
        if kind == "debuglink"
          crc_at = (nul + 4).div(4) * 4
          return fail_row.call("truncated") if crc_at + 4 > body.bytesize
          row["crc32_hex"] = "%08x" % body.unpack1(@int, offset: crc_at)
        else
          size = body.bytesize - nul - 1
          row["build_id_hex"] = body.byteslice(nul + 1, size).unpack1("H*") if size.between?(1, 256)
        end
        if nul.between?(1, 4096)
          row["filename"] = { "text" => latin(body.byteslice(0, nul)), "encoding" => "latin1", "trust" => "observed-untrusted" }
        end
        return fail_row.call("missing_build_id") if size == 0
        return fail_row.call("empty_name") if nul.zero?
        return fail_row.call("name_exceeds_limit") if nul > 4096
        return fail_row.call("build_id_exceeds_limit") if size && size > 256
        row
      end

      def lookup_paths(hex, name, alt)
        paths = {}
        build_path = ->(id) { "/usr/lib/debug/.build-id/#{id[0, 2]}/#{id[2..]}.debug" }
        paths["build_id"] = build_path.call(hex) if hex
        if name && (name.match?(%r{[/\\]}) || %w[. ..].include?(name))
          caveat("name_not_single_segment", "The debuglink file name is not a single path segment, so directory lookup paths were not derived.")
        elsif name
          directory = File.dirname(@header.dig("artifact", "path")).delete_suffix("/")
          paths["debug_subdirectory"] = "#{directory}/.debug/#{name}"
          paths["global_debug_directory"] = "/usr/lib/debug#{directory}/#{name}"
        end
        paths["alt_build_id"] = build_path.call(alt) if alt
        paths.map { |kind, path| { "kind" => kind, "path" => path, "trust" => "observed-untrusted" } }
      end

      def compare(path, expected, identity)
        other = Image.new(path, @limits, candidate: true)
        candidate = other.header.fetch("artifact").merge(other.header.slice("format", "byte_order"))
        candidate["debug_info"] = other.presence(".debug_info", ".zdebug_info")
        candidate["symtab"] = other.presence(".symtab")
        if candidate["bytes"] > @limits["max_file_bytes"]
          caveat("candidate_prefix_only", "The candidate is larger than max_file_bytes. Its CRC32 and SHA-256 cover the whole file, but its sections and GNU build-id were not decoded.")
        end
        observed = "%08x" % other.crc
        crc = { "expected_hex" => expected, "observed_hex" => observed, "reason" => expected ? nil : "debuglink_crc_absent",
          "status" => expected ? (expected == observed ? "match" : "mismatch") : "unavailable" }
        id = other.build_id
        unavailable = if !identity["hex"]
          "binary_build_id_#{identity['status']}"
        elsif !id["hex"]
          other.identity_issue || "candidate_build_id_#{id['status']}"
        end
        build = { "binary_hex" => identity["hex"], "candidate_hex" => id["hex"], "reason" => unavailable,
          "status" => unavailable ? "unavailable" : (id["hex"] == identity["hex"] ? "match" : "mismatch") }
        checks = { "crc32" => crc, "build_id" => build }
        mismatches = checks.select { |_, check| check["status"] == "mismatch" }.keys
        if mismatches.any?
          status, reason = "does_not_match", "#{mismatches.join('_and_')}_mismatch"
        elsif checks.values.any? { |check| check["status"] == "match" }
          status = "matches"
          if checks.values.any? { |check| check["status"] == "unavailable" }
            caveat("unavailable_check", "An unavailable CRC32 or build-id check is not a match.")
          end
        else
          status, reason = "cannot_verify", "no_comparable_identity"
          caveat("cannot_verify", "Neither the debuglink CRC32 nor the GNU build-id could be compared with the candidate.")
        end
        [candidate, checks.merge("status" => status, "reason" => reason)]
      end
    end
  end
end
