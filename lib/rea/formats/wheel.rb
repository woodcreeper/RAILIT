module Rea
  module Formats
    class Wheel < Package
      NAME = "REA Python wheel reader"
      LIMITATIONS = [
        "This workflow reads the wheel ZIP and its .dist-info metadata without installing, importing, or executing the package, resolving dependencies, or contacting an index.",
        "Metadata fields, requirements and entry points are recorded as declared; they do not establish runtime behavior or package safety.",
        "Member roles are derived from path names in the ZIP; what an installer places or an interpreter loads is not observed.",
        "A verified member matches the digest this wheel's own RECORD declares; that does not establish who built the wheel or that it matches a file published by an index.",
        "Directory ZIP markers are omitted from contents; only file members are listed."
      ].freeze
      STATES = %w[verified hash_mismatch size_mismatch no_hash unsupported_algorithm not_listed record_signature not_verified].freeze
      HASHES = { "sha256" => Digest::SHA256, "sha384" => Digest::SHA384, "sha512" => Digest::SHA512 }.freeze

      def parse(bytes)
        @examined = @verified = @stopped = @encrypted = 0
        files = inventory(bytes) { |path| { "role" => role(path) } }
        name = filename
        @limitations << "The selected file name is not a wheel file name ({distribution}-{version}(-{build})?-{python}-{abi}-{platform}.whl); name components were not read." unless name
        dirs = @entries.keys.filter_map { |path| path[%r{\A([^/]*\.dist-info)/}, 1] }.uniq
        case dirs.size
        when 0 then @limitations << "No .dist-info directory is present; wheel metadata was not decoded."
        when 1 then @dir = dirs.first
        else @limitations << "More than one .dist-info directory is present (#{dirs.map(&:to_json).join(", ")}); wheel metadata was not decoded."
        end
        metadata = headers("METADATA", %w[metadata-version name version summary requires-python license license-expression],
          "requires-dist" => "requires_dist", "provides-extra" => "provides_extra")
        wheel = headers("WHEEL", %w[root-is-purelib wheel-version generator build], "tag" => "tags")
        if name && wheel && wheel["tags"].any?
          python, abi, platform = name.values_at("python_tags", "abi_tags", "platform_tags")
          tags = python.product(abi, platform).map { |tag| tag.join("-") }
          @limitations << "The compatibility tags in the file name differ from the Tag fields in WHEEL." unless tags.uniq.sort == wheel["tags"].uniq.sort
        end
        points = entry_points
        @signatures = %w[RECORD.jws RECORD.p7s].map { |s| "#{@dir}/#{s}" }.select { |p| @dir && @entries.key?(p) }
        @limitations << "RECORD signature member(s) #{@signatures.map(&:to_json).join(", ")} are present and were not verified." if @signatures.any?
        record = read_record(files)
        @limitations << "RECORD was not decoded, so no member was compared with a recorded digest." unless record
        counts = STATES.to_h { |s| [s, 0] }
        files.each do |file|
          state = verify(file)
          file["record"] = state.tr("_", "-")
          counts[state] += 1
        end
        budget = @limits["max_verified_bytes"]
        skipped = record && budget.zero?
        @limitations << "max_verified_bytes is 0, so no member was hashed against RECORD." if skipped
        @limitations << "#{@stopped} member(s) were not hashed because the #{budget}-byte max_verified_bytes budget was exhausted; raise max_verified_bytes to verify them." if @stopped.positive?
        @limitations << "#{@encrypted} encrypted member(s) were not extracted or hashed." if @encrypted.positive?
        status = skipped || @stopped.positive? || @encrypted.positive? ? "partial" : "complete"
        roots = @entries.keys.reject { |p| p.match?(%r{\A[^/]*\.(dist-info|data)/}) }.map { |p| p.partition("/").first }.uniq
        { "filename" => name, "dist_info" => @dir, "metadata" => metadata, "wheel" => wheel, "entry_points" => points,
          "record" => record, "record_states" => counts, "top_level" => roots, "contents" => files, "limitations" => @limitations,
          "coverage" => { "status" => status, "entries" => files.size, "examined_metadata_bytes" => @examined, "verified_bytes" => @verified } }
      end

      private

      def role(path)
        return "dist-info" if path.match?(%r{\A[^/]*\.dist-info/})
        return "native-extension" if path.match?(/\.(?:so(?:\.\d+)*|pyd|dylib|dll)\z/i)
        return "python-source" if path.match?(/\.pyi?\z/i)
        return "python-bytecode" if path.match?(/\.pyc\z/i)
        path.match?(%r{\A[^/]*\.data/}) ? "data" : "other"
      end

      def filename
        base = File.basename(@path)
        return unless base.match?(/\.whl\z/i)
        parts = base[0...-4].split("-", -1)
        return unless parts.size.between?(5, 6) && parts.none?(&:empty?)
        build = parts[2] if parts.size == 6
        return if build && !build.match?(/\A\d/)
        tags = parts.last(3).map { |t| t.split(".", -1) }
        return if tags.flatten.include?("")
        { "distribution" => parts.first, "version" => parts[1], "build" => build,
          "python_tags" => tags[0], "abi_tags" => tags[1], "platform_tags" => tags[2] }
      end

      def text(name)
        return unless @dir
        path = "#{@dir}/#{name}"
        entry = @entries[path]
        if !entry
          @limitations << "#{path.to_json} is not present." unless name == "entry_points.txt"
        elsif entry.encrypted?
          @limitations << "#{path.to_json} is encrypted and was not extracted."
        else
          data = read_member(path, "max_metadata_bytes")
          @examined += data.bytesize
          source = { "path" => path, "bytes" => data.bytesize }
          data = data.delete_prefix("\xef\xbb\xbf".b).force_encoding("UTF-8")
          return [source, data] if data.valid_encoding?
          @limitations << "#{path.to_json} is not valid UTF-8 text; it was not decoded."
        end
        nil
      end

      def headers(file, singles, multiples)
        source, data = text(file)
        return unless data
        fields = Hash.new { |h, k| h[k] = [] }
        last = nil
        bad = 0
        data.gsub(/\r\n?/, "\n").each_line(chomp: true) do |line|
          break if line.empty?
          if last && line.start_with?(" ", "\t")
            last << "\n" << line.strip
          elsif (match = /\A([!-9;-~]+):(.*)\z/.match(line))
            last = match[2].strip
            fields[match[1].downcase] << last
          else
            bad += 1
          end
        end
        unparsed(source, bad)
        repeats = singles.select { |key| fields[key].size > 1 }
        @limitations << "#{source["path"].to_json} declares single-use field(s) #{repeats.join(", ")} more than once; each was left unread." if repeats.any?
        result = { "source" => source }
        singles.each do |key|
          value = fields[key].one? ? clean(fields[key].first) : nil
          result[key.tr("-", "_")] = key == "root-is-purelib" ? boolean(value) : value
        end
        multiples.each { |key, output| result[output] = fields[key].filter_map { |v| clean(v) } }
        result
      end

      def unparsed(source, count)
        @limitations << "#{count} line(s) of #{source["path"].to_json} are not in the expected form and were omitted." if count.positive?
      end

      def entry_points
        source, data = text("entry_points.txt")
        return [] unless data
        group = nil
        bad = 0
        result = []
        data.gsub(/\r\n?/, "\n").each_line(chomp: true) do |raw|
          line = raw.strip
          next if line.empty? || line.start_with?("#", ";")
          if line.start_with?("[")
            group = clean(line[/\A\[(.*)\]\z/, 1])
            bad += 1 unless group
          elsif group && line.include?("=") && !line.start_with?("=")
            name, _, value = line.partition("=")
            result << { "group" => group, "name" => name.strip, "value" => value.strip }
          else
            bad += 1
          end
        end
        unparsed(source, bad)
        result
      end

      def read_record(files)
        require "csv"
        source, data = text("RECORD")
        return unless data
        names = files.flat_map { |f| f.values_at("path", "name") }.to_h { |p| [p, true] }
        @rows, missing = {}, {}
        rows = bad = repeats = omitted = 0
        CSV.new(data, skip_blanks: true, nil_value: "").each do |row|
          path, hash, size = row
          if row.size != 3 || path.empty? || (!hash.empty? && !hash.match?(/\A[^=]+=.+\z/m))
            bad += 1
            next
          end
          rows += 1
          if @rows.key?(path) || missing.key?(path)
            repeats += 1
          elsif names.key?(path)
            @rows[path] = [hash, size.match?(/\A\d{1,15}\z/) ? size.to_i : nil]
          elsif missing.size < @limits["max_entries"]
            missing[path] = true
          else
            omitted += 1
          end
        end
        @limitations << "#{bad} RECORD row(s) do not have a path, an empty or algorithm=digest hash, and a size; they were omitted." if bad.positive?
        @limitations << "#{repeats} RECORD row(s) repeat an earlier row's path; each member was compared with the first row for its path." if repeats.positive?
        @limitations << "#{omitted} further RECORD row(s) name no member; rows_without_member lists the first #{missing.size}, bounded by max_entries." if omitted.positive?
        { "source" => source, "rows" => rows, "rows_without_member" => missing.keys, "rows_without_member_omitted" => omitted, "signature_members" => @signatures }
      rescue CSV::MalformedCSVError
        raise Error, "Malformed wheel RECORD."
      end

      def verify(file)
        return "not_verified" unless @rows
        path = file["path"]
        row = @rows[file["name"]] || @rows[path]
        return @signatures.include?(path) ? "record_signature" : "not_listed" unless row
        hash, size = row
        return "no_hash" if hash.empty?
        algorithm, _, expected = hash.partition("=")
        digest = HASHES[algorithm.downcase]&.new
        return "unsupported_algorithm" unless digest
        if file["encrypted"]
          @encrypted += 1
          return "not_verified"
        end
        declared = file["uncompressed_size"]
        return "size_mismatch" if size && size != declared
        budget = @limits["max_verified_bytes"]
        return "not_verified" if budget.zero?
        if declared > budget - @verified
          @stopped += 1
          return "not_verified"
        end
        each_chunk(path, "max_verified_bytes") { |chunk| digest << chunk }
        @verified += declared
        digest.base64digest.tr("+/", "-_").delete("=") == expected.sub(/=+\z/, "") ? "verified" : "hash_mismatch"
      end
    end
  end
end
