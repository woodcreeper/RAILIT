require "stringio"
require "zlib"

module Rea
  class Archive
    MAX_ENTRIES = 10_000
    MAX_BYTES = 256 << 20
    GZIP = "\x1F\x8B".b.freeze
    attr_reader :metadata, :limitations

    def self.tar?(bytes)
      header = if bytes.start_with?(GZIP)
        Zlib::GzipReader.wrap(StringIO.new(bytes)) { |io| io.read(512) }
      else
        bytes
      end
      header&.byteslice(257, 5) == "ustar"
    rescue Zlib::Error
      false
    end

    def initialize(settings: nil, &visit)
      @max_entries = settings ? settings["artifact.member_count"] : MAX_ENTRIES
      @max_header = settings ? settings["asar.max_header_bytes"] : 16 << 20
      @visit = visit
      @seen = {}
      @remaining = MAX_BYTES
      @limitations = []
      @prefixed = 0
    end

    def directory(root)
      require "find"
      Find.find(root, ignore_error: false) do |path|
        next if path == root
        name = path.delete_prefix(root.end_with?("/") ? root : root + "/")
        stat = File.lstat(path)
        if stat.directory?
          emit(name, nil, stat.executable?)
        elsif stat.file?
          emit(name, Rea.read(path, limit: @remaining), stat.executable?)
        else
          raise Error, "Unsupported directory entry #{name} (#{stat.ftype}). Links are never followed."
        end
      end
    end

    def zip(bytes)
      require "zip"
      @limitations << "ZIP inventory lists central-directory entries only. Non-entry bytes, including leading bytes before the first entry such as a self-extractor stub, an APK Signing Block before the central directory or a ZIP comment after it, are not occurrences."
      count = Zip::CentralDirectory.new.count_entries(StringIO.new(bytes))
      raise Error, "Too many ZIP members." if count > @max_entries
      zip = Zip::File.open_buffer(bytes)
      raise Error, "Duplicate or missing ZIP entries." unless count == zip.size
      zip.each do |entry|
        raise Error, "Unsupported ZIP entry #{entry.name}." if entry.encrypted? || entry.symlink?
        data = unless entry.directory?
          check_size(entry.size)
          chunk = entry.get_input_stream { |io| io.read(entry.size + 1) } || "".b
          unless chunk.bytesize == entry.size && Zlib.crc32(chunk) == entry.crc
            raise Error, "ZIP integrity mismatch for #{entry.name}."
          end
          chunk
        end
        fields = data ? { "compressed_size" => entry.compressed_size } : {}
        archive_member(entry.name, data, !!(data && entry.unix_perms&.anybits?(0o111)), fields)
      end
      prefix_limitation("ZIP")
    rescue Zip::Error, Zlib::Error, EOFError, ArgumentError, RangeError
      raise Error, "Invalid or unsupported ZIP archive."
    end

    def tar(bytes)
      require "rubygems/package"
      gzip = bytes.start_with?(GZIP)
      if gzip
        bytes = Zlib::GzipReader.wrap(StringIO.new(bytes)) { |io| io.read(MAX_BYTES + 1) }
        check_size(bytes&.bytesize)
      end
      raise Error, "Truncated TAR archive." unless (bytes.size % 512).zero?
      @limitations << "tar inventory lists ustar, pax and GNU members of a plain or gzip-compressed tar stream. Hard links, devices, FIFOs and sparse members are reported as omissions and not read; member bytes are not interpreted."
      io = StringIO.new(bytes)
      dialects = []
      pax = 0
      pending = nil
      Gem::Package::TarReader.new(io) do |tar|
        tar.each do |entry|
          block = bytes.byteslice(io.pos - 512, 512)
          block[148, 8] = " " * 8
          unless block.byteslice(257, 5) == "ustar" && block.sum(32) == entry.header.checksum
            raise Error, "Invalid TAR header or checksum."
          end
          dialects << (block.getbyte(262) == 32 ? "gnu" : "ustar")
          header = entry.header
          if %w[x g L].include?(header.typeflag)
            raise Error, "TAR extended header exceeds 1 MiB." if entry.size > 1 << 20
            if header.typeflag == "L"
              pending = entry.read.delete_suffix("\0")
            else
              pax += 1
              path = pax_path(entry.read)
              pending = path if path && header.typeflag == "x"
            end
            next
          end
          name = pending || entry.full_name
          pending = nil
          raise Error, "Unsupported TAR member." unless entry.file? || entry.directory?
          check_size(entry.size)
          offset = io.pos
          data = entry.file? ? entry.read : nil
          raise Error, "Truncated TAR member." if entry.file? && data&.bytesize != entry.size
          fields = { "format_metadata" => {
            "kind" => "tar-entry", "header_offset" => offset - 512, "data_offset" => offset,
            "typeflag" => header.typeflag, "mode" => header.mode, "uid" => header.uid, "gid" => header.gid,
            "mtime" => header.mtime, "uname" => header.uname, "gname" => header.gname, "link_name" => nil
          } }
          fields["source_location"] = { "offset" => offset, "length" => data.size } if data && !gzip
          archive_member(name, data, entry.file? && header.mode.anybits?(0o111), fields)
        end
      end
      ending = io.pos - 512
      raise Error, "Invalid TAR end marker." if pending || ending.negative? || bytes.size - ending < 1024 || bytes.byteslice(ending..).count("^\0") != 0
      @metadata = { "kind" => "tar", "compression" => gzip ? "gzip" : "none", "dialects" => dialects.uniq.sort,
        "pax_headers" => pax, "member_count" => @seen.size, "tar_stream_bytes" => bytes.size, "end_state" => "end-marker",
        "end_offset" => ending, "trailing_nonzero_bytes" => 0 }
      prefix_limitation("tar")
    rescue Gem::Package::Error, Zlib::Error, EOFError, ArgumentError
      raise Error, "Invalid TAR archive."
    end

    def asar(bytes)
      prefix, length, payload, json_length = bytes.unpack("V4")
      raise Error, "Invalid ASAR header." unless prefix == 4 && length && length + 8 <= bytes.size &&
        payload == length - 4 && json_length && json_length <= length - 8
      raise Error, "ASAR header exceeds the configured limit." if json_length > @max_header
      header = Rea.json(bytes.byteslice(16, json_length))
      raise Error, "Missing ASAR file tree." unless header.is_a?(Hash)
      visit_asar(header["files"], "", bytes, length + 8)
    end

    private

    def pax_path(payload)
      path = nil
      offset = 0
      while offset < payload.bytesize
        match = /\G(\d{1,8}) /.match(payload, offset)
        finish = offset + (match ? match[1].to_i : 0)
        unless match && finish.between?(match.end(0) + 3, payload.bytesize) && payload.getbyte(finish - 1) == 10
          raise Error, "Malformed TAR extended header."
        end
        key, separator, value = payload.byteslice(match.end(0)...(finish - 1)).partition("=")
        raise Error, "Invalid TAR attribute." if key.empty? || separator.empty? || key.start_with?("GNU.sparse.")
        path = value if key == "path"
        offset = finish
      end
      path
    end

    def archive_member(source, data, executable, attributes)
      source = source.dup.force_encoding("UTF-8")
      name = source.sub(/\A(?:\.\/)+/, "").delete_suffix("/")
      return if data.nil? && (name == "." || (name.empty? && source.start_with?("./")))
      if source.start_with?("./")
        @prefixed += 1
        attributes["source_path"] = source
      end
      emit(name, data, executable, attributes)
    end

    def prefix_limitation(format)
      return if @prefixed.zero?
      @limitations << "#{@prefixed} #{format} member name(s) have a leading current-directory prefix (./) omitted from their logical paths; each occurrence's source_path keeps the recorded name."
    end

    def visit_asar(files, prefix, bytes, start)
      raise Error, "Invalid ASAR tree." unless files.is_a?(Hash)
      files.each do |key, entry|
        name = prefix + key
        raise Error, "Invalid ASAR entry." unless entry.is_a?(Hash) && !key.include?("/")
        if entry.key?("files")
          emit(name, nil, false)
          visit_asar(entry["files"], name + "/", bytes, start)
        else
          raise Error, "Missing packed data for #{name}." unless entry["offset"].is_a?(String) && entry["offset"].match?(/\A\d{1,18}\z/) && !entry["unpacked"]
          size = entry["size"]
          check_size(size)
          data = bytes.byteslice(start + entry["offset"].to_i, size)
          raise Error, "Truncated ASAR member." unless data&.size == size
          integrity = entry["integrity"]
          if entry.key?("integrity") && !(integrity.is_a?(Hash) && integrity["algorithm"] == "SHA256" && integrity["hash"] == Digest::SHA256.hexdigest(data))
            raise Error, "Unverified ASAR integrity for #{name}."
          end
          fields = { "unpacked" => false }
          if integrity
            fields["declared_integrity"] = { "algorithm" => "sha256", "digest" => integrity["hash"] }
            if integrity.key?("blockSize") || integrity.key?("blocks")
              fields["limitations"] = ["ASAR block integrity declarations were not validated. Whole-file digest comparison does not establish block integrity or Electron runtime acceptance."]
            end
          end
          emit(name, data, entry["executable"] == true, fields)
        end
      end
    end

    def check_size(n)
      raise Error, "Invalid size or expanded input exceeds 256 MiB." unless n.is_a?(Integer) && n.between?(0, @remaining)
    end

    def emit(name, data, executable, attributes = {})
      name = name.dup.force_encoding("UTF-8")
      raise Error, "Too many entries (maximum #{@max_entries})." if @seen.size >= @max_entries
      if name.empty? || !name.valid_encoding? || name.include?("\0") || name.include?("\\") || name.match?(/\A[A-Za-z]:\//) ||
          name.split("/", -1).intersect?(["", ".", ".."]) || @seen.key?(name)
        raise Error, "Unsafe or duplicate member path."
      end
      @seen[name] = true
      @remaining -= data.bytesize if data
      @visit.call(name, data, executable, attributes)
    end
  end
end
