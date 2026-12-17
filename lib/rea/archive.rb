require "stringio"

module Rea
  class Archive
    MAX_ENTRIES = 10_000
    MAX_BYTES = 256 << 20

    def initialize(&visit)
      @visit = visit
      @seen = {}
      @remaining = MAX_BYTES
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
      count = Zip::CentralDirectory.new.count_entries(StringIO.new(bytes))
      raise Error, "Too many ZIP members." if count > MAX_ENTRIES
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
        emit(entry.name.delete_suffix("/"), data, entry.unix_perms&.anybits?(0o111))
      end
    rescue Zip::Error, Zlib::Error, EOFError, ArgumentError, RangeError
      raise Error, "Invalid or unsupported ZIP archive."
    end

    def tar(bytes)
      require "rubygems/package"
      Gem::Package::TarReader.new(StringIO.new(bytes)) do |tar|
        tar.each do |entry|
          name = entry.full_name.delete_prefix("./").delete_suffix("/")
          next if entry.directory? && ["", "."].include?(name)
          raise Error, "Unsupported TAR member." unless entry.file? || entry.directory?
          check_size(entry.size)
          data = entry.file? ? entry.read : nil
          raise Error, "Truncated TAR member." if entry.file? && data&.bytesize != entry.size
          emit(name, data, entry.header.mode.anybits?(0o111))
        end
      end
    rescue Gem::Package::Error, EOFError, ArgumentError
      raise Error, "Invalid TAR archive."
    end

    def asar(bytes)
      prefix, length, payload, json_length = bytes.unpack("V4")
      raise Error, "Invalid ASAR header." unless prefix == 4 && length && length + 8 <= bytes.size &&
        payload == length - 4 && json_length && json_length <= length - 8
      header = Rea.json(bytes.byteslice(16, json_length))
      raise Error, "Missing ASAR file tree." unless header.is_a?(Hash)
      visit_asar(header["files"], "", bytes, length + 8)
    end

    private

    def visit_asar(files, prefix, bytes, start)
      raise Error, "Invalid ASAR tree." unless files.is_a?(Hash)
      files.each do |key, entry|
        name = prefix + key
        raise Error, "Invalid ASAR entry." unless entry.is_a?(Hash) && !key.include?("/")
        if entry.key?("files")
          emit(name, nil, nil)
          visit_asar(entry["files"], name + "/", bytes, start)
        else
          raise Error, "Missing packed data for #{name}." unless entry["offset"].is_a?(String) && entry["offset"].match?(/\A\d{1,18}\z/) && !entry["unpacked"]
          size = entry["size"]
          check_size(size)
          data = bytes.byteslice(start + entry["offset"].to_i, size)
          raise Error, "Truncated ASAR member." unless data&.size == size
          integrity = entry["integrity"]
          if integrity && !(integrity.is_a?(Hash) && integrity["algorithm"] == "SHA256" && integrity["hash"] == Digest::SHA256.hexdigest(data))
            raise Error, "Unverified ASAR integrity for #{name}."
          end
          emit(name, data, entry["executable"] == true)
        end
      end
    end

    def check_size(n)
      raise Error, "Invalid size or expanded input exceeds 256 MiB." unless n.is_a?(Integer) && n.between?(0, @remaining)
    end

    def emit(name, data, executable)
      name = name.dup.force_encoding("UTF-8")
      raise Error, "Too many entries (maximum #{MAX_ENTRIES})." if @seen.size >= MAX_ENTRIES
      if name.empty? || !name.valid_encoding? || name.include?("\0") || name.include?("\\") ||
          name.split("/", -1).intersect?(["", ".", ".."]) || @seen.key?(name)
        raise Error, "Unsafe or duplicate member path."
      end
      @seen[name] = true
      @remaining -= data.bytesize if data
      @visit.call(name, data, executable)
    end
  end
end
