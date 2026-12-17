module Rea
  module Packages
    class Deb < Reader
      NAME = "REA Debian package reader"
      FILE_BYTES = [64 << 20, 512 << 20, 16].freeze
      LIMITATIONS = [
        "This workflow reads the .deb ar container and its control/data tars without installing the package or running maintainer scripts.",
        "Package signatures (debsig/dpkg-sig) are not verified.",
        "Maintainer-script text is not returned; only the interpreter line and byte length are observed.",
        "md5sums cross-check compares listed paths to the data inventory and does not hash file contents."
      ].freeze
      TYPES = %w[file hardlink symlink character block directory fifo].freeze
      RELATIONS = %w[Depends Pre-Depends Recommends Suggests Conflicts Breaks Replaces Provides Enhances].freeze
      SCRIPTS = %w[preinst postinst prerm postrm config].freeze
      MAGIC = "!<arch>\n"
      DEPENDENCY = /\A([a-z0-9][a-z0-9+.\-]*)(?::([a-z0-9][a-z0-9-]*))?\s*(?:\(\s*(<<|<=|=|>=|>>)([^)]+)\)\s*)?(?:\[([^\]]+)\])?\z/i

      def parse(bytes)
        require "rubygems/package"
        @files, @parts, @issues, @extras = {}, {}, [], []
        @coverage = { "control_entries" => 0, "data_entries" => 0, "examined_control_bytes" => 0, "examined_data_bytes" => 0 }
        members = ar_members(bytes)
        version = clean(utf8(@parts["debian-binary"]&.last))
        archive("control") if @parts["control"]
        fields = control if @coverage["control_entries"].positive?
        files = @parts["data"] ? archive("data") : []
        check = cross_check(files)
        @limitations << "No control.tar member was present." unless @parts["control"]
        @limitations << "No data.tar member was present." unless @parts["data"]
        @limitations << "control.tar held no control file." if @parts["control"] && !@control
        @limitations << "No debian-binary member was present." unless @parts["debian-binary"]
        @limitations << "debian-binary format version is unknown." unless version
        complete = @issues.empty? && @extras.empty? && version && @control && @parts["data"] && !@trailing
        { "ar" => { "magic" => MAGIC, "format_version" => version, "members" => members, "extra_member_names" => @extras },
          "control" => fields, "data_entries" => files, "md5sums_cross_check" => check, "issues" => @issues,
          "coverage" => @coverage.merge("ar_members" => members.size, "status" => complete ? "complete" : "partial") }
      rescue Gem::Package::Error, Zlib::Error, EOFError, ArgumentError, RangeError
        raise Error, "Invalid Debian archive."
      end

      private

      def utf8(bytes)
        text = bytes&.dup&.force_encoding("UTF-8")
        text if text&.valid_encoding?
      end

      def ar_members(bytes)
        raise Error, "Expected a Debian ar archive." unless bytes.start_with?(MAGIC)
        max = limit("max_ar_members", 32, 256)
        offset = MAGIC.bytesize
        members = []
        while offset < bytes.bytesize
          header = bytes.byteslice(offset, 60)
          break if header.size < 60 && header.count("^\0").zero?
          raise Error, "Invalid ar header." unless header.size == 60 && header.end_with?("`\n") && header[48, 10].strip.match?(/\A\d+\z/)
          raise Error, "Exceeded max_ar_members." if members.size >= max
          size = header[48, 10].to_i
          start = offset + 60
          offset = start + size + size % 2
          raise Error, "Truncated ar member." if start + size > bytes.bytesize
          name = header[0, 16].strip
          case name
          when /\A#1\/(\d+)\z/
            length = $1.to_i
            raise Error, "Invalid ar long name." if length > size || length > 4096
            name = bytes.byteslice(start, length).delete_suffix("\0")
            start += length
            size -= length
          when "//" then names = bytes.byteslice(start, size)
          when %r{\A/(\d+)\z}
            name = names&.byteslice($1.to_i, 4098)&.split("\n", 2)&.first&.delete_suffix("/")
          else name = name.delete_suffix("/")
          end
          name = utf8(name)
          raise Error, "Invalid ar member name." if !name || name.empty? || name.include?("\0") || name.bytesize > 4096
          payload = bytes.byteslice(start, size)
          role = name.downcase[/\A(debian-binary\z|(?:control|data)(?=\.tar(?:\.|\z)))/] || "unknown"
          kind = compression(name.downcase, payload)
          members << { "name" => name, "role" => role, "offset" => start, "size" => size, "compression" => kind }
          if role == "unknown" || @parts.key?(role)
            @extras << name
            @limitations << "ar member #{name} repeats an earlier member's role and was not read." if @parts.key?(role)
          else
            @parts[role] = [name, kind, payload]
          end
        end
        members
      end

      def compression(name, payload)
        return "gzip" if name.end_with?(".tar.gz", ".tar.gzip") || payload.start_with?("\x1f\x8b".b)
        return "xz" if name.end_with?(".tar.xz") || payload.start_with?("\xfd7zXZ\0".b)
        return "zstd" if name.end_with?(".tar.zst", ".tar.zstd") || payload.start_with?("\x28\xb5\x2f\xfd".b)
        return "bzip2" if name.end_with?(".tar.bz2", ".tar.bzip2") || payload.start_with?("BZh")
        return "lzma" if name.end_with?(".tar.lzma")
        name.end_with?(".tar") ? "none" : "unknown"
      end

      def xz(payload, maximum)
        require "xz"
        data = "".b
        XZ.decompress_stream(StringIO.new(payload), memory_limit: 128 << 20, external_encoding: Encoding::BINARY) do |chunk|
          raise Error, "Expanded xz exceeds its byte limit." if data.bytesize + chunk.bytesize > maximum
          data << chunk
        end
        data
      rescue LoadError, Fiddle::DLError
        raise Error, "XZ packages require ruby-xz and liblzma."
      rescue XZ::LZMAError
        raise Error, "Invalid or oversized XZ stream."
      end

      def logical(path)
        path.sub(%r{\A(?:\./)+}, "").sub(%r{/+\z}, "")
      end

      def archive(role)
        name, kind, payload = @parts.fetch(role)
        limit_entries = limit("max_#{role}_entries", 4096, 65_536)
        maximum = role == "control" ? limit("max_control_bytes", 1 << 20, 16 << 20) : limit("max_data_bytes", 32 << 20, 256 << 20)
        bytes = case kind
        when "none" then payload
        when "gzip" then Zlib::GzipReader.wrap(StringIO.new(payload)) { |io| io.read(maximum + 1) || "".b }
        when "xz" then xz(payload, maximum)
        else raise Error, "Unsupported Debian compression #{kind}."
        end
        raise Error, "#{name} exceeds its byte limit." if bytes.bytesize > maximum
        raise Error, "Truncated TAR." unless bytes.size % 512 == 0
        @coverage["examined_#{role}_bytes"] = bytes.size
        io = StringIO.new(bytes)
        entries = []
        Gem::Package::TarReader.new(io) do |tar|
          tar.each do |entry|
            raise Error, "Exceeded max_#{role}_entries." if entries.size >= limit_entries
            h = entry.header
            block = bytes.byteslice(io.pos - 512, 512)
            block[148, 8] = " " * 8
            raise Error, "Invalid TAR member." unless h.checksum == block.sum(32) && entry.size.between?(0, bytes.bytesize - io.pos)
            raise Error, "Unsupported extended TAR header." if %w[x g L K S].include?(h.typeflag)
            path = logical(utf8(entry.full_name) || raise(Error, "Invalid TAR filename."))
            path = "." if path.empty?
            type = h.typeflag.match?(/\A[0-6]\z/) ? TYPES[h.typeflag.to_i] : "unknown"
            type = "directory" if type == "file" && entry.full_name.end_with?("/")
            link = utf8(h.linkname) if %w[symlink hardlink].include?(type)
            entries << { "path" => path, "type" => type, "mode" => "%04o" % h.mode, "size" => entry.size, "uid" => h.uid,
              "gid" => h.gid, "user" => clean(utf8(h.uname)), "group" => clean(utf8(h.gname)), "link_target" => link }
            @files[path] = entry.read || "".b if role == "control" && type == "file"
          end
        end
        trailing = bytes.byteslice(io.pos..).to_s.count("^\0")
        if trailing.positive?
          @trailing = true
          @limitations << "#{trailing} non-zero byte(s) follow the tar end-of-archive marker in #{name}; they were not inventoried."
        end
        @coverage["#{role}_entries"] = entries.size
        entries
      end

      def issue(field, detail)
        @issues << { "field" => field, "member" => "control.tar", "offset" => nil, "kind" => "malformed", "detail" => detail }
        nil
      end

      def version(raw)
        return unless raw
        prefix, rest = raw.include?(":") ? raw.split(":", 2) : [nil, raw]
        upstream, _, revision = rest.rpartition("-")
        upstream, revision = rest, nil unless rest.include?("-")
        return issue("Version", "Version has an empty upstream version or Debian revision.") if upstream.empty? || revision == ""
        if prefix
          epoch = Integer(prefix, 10, exception: false) if prefix.bytesize <= 11
          unless prefix.match?(/\A[+-]?\d+\z/) && epoch&.between?(0, 0x7fffffff)
            epoch = issue("Version", "Version epoch must be a non-negative decimal integer that fits in a signed 32-bit field.")
          end
        end
        { "raw" => raw, "epoch" => epoch, "upstream" => upstream, "revision" => revision }
      end

      def dependency(spec)
        match = DEPENDENCY.match(spec)
        return unless match
        name, qualifier, op, ver, arch = match.captures
        return if op && !clean(ver)
        if arch
          list = arch.split
          negated = list.first&.start_with?("!")
          return if list.empty? || list.any? { |a| a.start_with?("!") != negated || a == "!" || a.start_with?("!!") }
          restriction = { "negated" => negated, "architectures" => list.map { |a| a.delete_prefix("!") } }
        end
        { "name" => name, "arch_qualifier" => qualifier, "operator" => op, "version" => clean(ver), "arch_restriction" => restriction }
      end

      def relationships(name, raw)
        return unless raw
        @remaining -= raw.count(",|") + 1
        raise Error, "Too many package relationships." if @remaining.negative?
        unread = []
        groups = raw.split(",").filter_map do |group|
          next if group.strip.empty?
          choices = group.split("|", -1).filter_map do |spec|
            choice = dependency(spec.strip)
            unread << spec.strip unless choice
            choice
          end
          choices if choices.any?
        end
        issue(name, "#{name} has #{unread.size} unreadable alternative(s); the first is #{JSON.generate(unread.first[0, 120])}.") if unread.any?
        groups
      end

      def control
        @control = utf8(@files["control"])
        values = {}
        key = nil
        @control.to_s.each_line(chomp: true) do |line|
          break if line.empty? && !values.empty?
          if key && line.start_with?(" ", "\t")
            values[key] << "\n" << line.strip
          elsif line.include?(":")
            key, _, value = line.partition(":")
            key = key.downcase.tr("-", "_")
            values[key] = value.strip
          end
        end
        result = %w[package architecture maintainer section priority source multi_arch].to_h { |field| [field, clean(values[field])] }
        result["version"] = version(clean(values["version"]))
        if (size = clean(values["installed_size"]))
          installed = size.to_i if size.match?(/\A\d{1,16}\z/)
          installed = issue("Installed-Size", "Installed-Size is not a non-negative integer.") unless installed&.between?(0, (1 << 53) - 1)
        end
        result["installed_size"] = installed
        essential = clean(values["essential"])&.downcase
        result["essential"] = { "yes" => true, "no" => false }[essential]
        issue("Essential", "Essential is not yes or no.") if essential && result["essential"].nil?
        @remaining = 65_536
        result["relationships"] = RELATIONS.to_h do |label|
          key = label.downcase.tr("-", "_")
          [key, relationships(label, values[key])]
        end
        issue("control", "control is not valid UTF-8.") if @files["control"] && !@control
        homepage = url(clean(values["homepage"]))
        @limitations << "Transport credentials were redacted from the Homepage URL." if homepage["url_credentials_redacted"]
        result["homepage"] = homepage["url"]
        result["description_summary"] = clean(values["description"]&.lines&.first)
        %w[conffiles md5sums].each do |file|
          count = utf8(@files[file])&.each_line&.count { |line| !line.strip.empty? }
          result[file] = { "present" => @files.key?(file), "count" => count }
        end
        result["maintainer_scripts"] = SCRIPTS.filter_map do |file|
          next unless (body = @files[file])
          line = body.start_with?("#!") ? clean(utf8(body.partition("\n").first.delete_prefix("#!"))) : nil
          { "name" => file, "bytes" => body.size, "interpreter" => line }
        end
        result
      end

      def cross_check(files)
        return unless @files["md5sums"]
        text = utf8(@files["md5sums"])
        if !text
          @limitations << "md5sums is not readable UTF-8 text; the md5sums cross-check is unknown."
        elsif !@parts["data"]
          @limitations << "No data.tar inventory was read; the md5sums cross-check is unknown."
        else
          inventory = files.select { |f| %w[file hardlink].include?(f["type"]) }.to_h { |f| [f["path"], true] }
          bad = 0
          listed = text.each_line(chomp: true).filter_map do |line|
            next if line.strip.empty?
            path = line[/\A[0-9a-f]{32} [ *](.+)\z/i, 1]
            bad += 1 unless path
            logical(path) if path
          end
          @limitations << "#{bad} md5sums line(s) are not md5sum digest lines and were not compared." if bad.positive?
          present = listed.count { |path| inventory.key?(path) }
          { "listed" => listed.size, "present" => present, "missing_from_inventory" => listed.size - present,
            "missing_from_md5sums" => (inventory.keys - listed).size }
        end
      end
    end
  end
end
