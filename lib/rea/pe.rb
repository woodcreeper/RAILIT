module Rea
  # PE file offsets only. The security directory is an offset, never an RVA.
  class Pe
    NAMES = %w[inspect_pe_overlay inspect_pe_certificates].freeze
    TYPES = %w[unknown x509 pkcs7 reserved ts_stack_signed].freeze
    OVERLAY_LIMITS = [
      "This inspection does not identify packers and does not claim that an overlay is a packed payload.",
      "This inspection does not verify Authenticode signatures, certificate chains, or digest coverage.",
      "Bytes inside the mapped image, including section slack between virtual size and raw size, are not reported as an overlay. Appended data can hide there.",
      "Matching nonzero SectionAlignment and FileAlignment below 512 bytes preserve raw pointers. Other images use 512-byte downward rounding."
    ].freeze
    CERTIFICATE_LIMIT = "This workflow does not verify signatures, certificate chains, timestamps, or Authenticode digest coverage of image bytes."

    def self.call(name, args)
      path = Rea.path(args["path"])
      limit = args.fetch("max_file_bytes", 64 << 20)
      raise Error, "Invalid PE byte limit." unless limit.is_a?(Integer) && limit.between?(64, 512 << 20)
      bytes = Rea.read(path, limit: limit)
      header = Native.header(bytes)
      raise Error, "Choose a PE executable." unless header && header["format"] == "pe"
      reader = new(bytes, header)
      sha = Digest::SHA256.hexdigest(bytes)
      locations = [{ "kind" => "artifact-path", "path" => path }]
      parameters = args.merge("path" => path)
      if name == "inspect_pe_overlay"
        result = reader.overlay
        result["ranges"].each { |row| locations << range(row["offset"], row["size"]) }
        provider = { "id" => "rea-pe-overlay", "name" => "REA PE overlay parser", "version" => "1" }
        confidence = "derived"
      else
        maximum = args.fetch("max_entries", 8)
        raise Error, "Choose 1–64 certificates." unless maximum.is_a?(Integer) && maximum.between?(1, 64)
        parameters.merge!("max_file_bytes" => limit, "max_entries" => maximum)
        result = reader.certificates(maximum)
        table = result.dig("table", "location")
        locations << range(table["offset"], table["bytes"]) if table
        provider = { "id" => "rea-pe-certificates", "name" => "REA PE certificate parser", "version" => "1" }
        provider = Evidence::PROVIDER if result.dig("coverage", "status") == "partial"
        confidence = "observed"
      end
      result["artifact"] = { "path" => path, "sha256" => sha, "bytes" => bytes.size }
      subject = Evidence.subject(path, sha, "pe", header["architecture"])
      Evidence.create(subject, name, result, parameters: parameters, provider: provider, confidence: confidence,
        locations: locations, limitations: result["limitations"])
    end

    def self.range(offset, size)
      { "kind" => "file-offset-range", "start" => offset, "end" => offset + size }
    end

    def initialize(bytes, header)
      @bytes = bytes
      @count = header.fetch("sections")
      optional = bytes.unpack1("@60V") + 24
      length = bytes.unpack1("@#{optional - 4}v")
      @sections = optional + length
      raise Error, "Truncated PE headers." if length < 96 || @sections + 40 * @count > bytes.size
      magic = bytes.unpack1("@#{optional}v")
      raise Error, "Unsupported PE optional header." unless [0x10b, 0x20b].include?(magic)
      wide = magic == 0x20b
      @common = { "format" => wide ? "pe32-plus" : "pe32", "machine" => header["machine"], "header_anomalies" => [] }
      @base = wide ? bytes.unpack1("@#{optional + 24}Q<") : bytes.unpack1("@#{optional + 28}V")
      page, file = bytes.unpack("@#{optional + 32}V2")
      @alignment = file.between?(1, 511) && page == file ? 1 : 512
      @headers = bytes.unpack1("@#{optional + 60}V")
      raise Error, "Invalid PE header size." unless @headers.between?(@sections + 40 * @count, bytes.size)
      directories = optional + (wide ? 112 : 96)
      raise Error, "Truncated PE directories." if directories > @sections
      count = bytes.unpack1("@#{directories - 4}V")
      raise Error, "Truncated PE directories." if directories + count * 8 > @sections
      return if count < 5
      @directory = directories + 32
      start, size = bytes.unpack("@#{@directory}V2")
      return if start.zero? && size.zero?
      unless start >= @headers && start % 8 == 0 && size >= 8 && start + size <= bytes.size
        raise Error, "Invalid PE certificate table."
      end
      @start, @size = start, size
    end

    def overlay
      finish = @headers
      sections = []
      @count.times do |i|
        pos = @sections + 40 * i
        size, pointer = @bytes.unpack("@#{pos + 16}V2")
        flags = @bytes.unpack1("@#{pos + 36}V")
        mapped = size.positive? && (flags.nobits?(0x80) || flags.anybits?(0x60))
        finish = [finish, pointer + size].max if mapped
        raise Error, "PE section outside file." if finish > @bytes.size
        next if i >= 96
        rounded = pointer - pointer % @alignment
        sections << { "index" => i, "name" => @bytes.unpack1("@#{pos}Z8").force_encoding("UTF-8").scrub,
          "pointer_to_raw_data" => pointer, "rounded_pointer_to_raw_data" => rounded, "size_of_raw_data" => size,
          "characteristics" => flags, "raw_pointer_rounded" => pointer != rounded, "extends_image" => mapped }
      end
      limits = OVERLAY_LIMITS.dup
      partial = sections.size < @count
      limits << "The image declares #{@count} sections; only the first 96 are listed. Every declared section counts toward the image end." if partial
      directory = @start ? { "status" => "table", "offset" => @start, "size" => @size } : { "status" => "absent" }
      ranges = []
      cursor = finish
      if @start && @start + @size > finish
        raise Error, "Certificate table overlaps the image boundary." if @start < finish
        ranges << describe(finish, @start) if @start > finish
        ranges << { "role" => "certificate_table", "offset" => @start, "size" => @size }
        cursor = @start + @size
      end
      ranges << describe(cursor, @bytes.size) if cursor < @bytes.size
      @common.merge("size_of_headers" => @headers, "image_end" => finish, "file_size" => @bytes.size,
        "present" => finish < @bytes.size, "raw_pointer_rounding" => { "alignment" => @alignment, "direction" => "down" },
        "sections" => sections, "section_coverage" => { "status" => partial ? "partial" : "complete",
          "declared" => @count, "reported" => sections.size }, "security_directory" => directory,
        "ranges" => ranges, "limitations" => limits)
    end

    def certificates(maximum)
      entries, limits = [], [CERTIFICATE_LIMIT]
      if @start
        table = { "location" => location(@start, @size), "data_directory_location" => location(@directory, 8) }
        cursor = @start
        while cursor < @start + @size
          raise Error, "Certificate count exceeds max_entries." if entries.size >= maximum
          raise Error, "Truncated certificate header." if @start + @size - cursor < 8
          length, revision, type = @bytes.unpack("@#{cursor}Vvv")
          raise Error, "Invalid certificate length." unless length.between?(8, @start + @size - cursor)
          payload = @bytes.byteslice(cursor + 8, length - 8)
          pkcs7 = type == 2 ? certificate_names(payload) : nil
          entries << { "index" => entries.size, "location" => location(cursor, length), "length" => length,
            "revision" => revision, "certificate_type" => type, "certificate_type_name" => TYPES.fetch(type, "unknown"),
            "payload" => { "location" => location(cursor + 8, payload.size), "bytes" => payload.size,
              "sha256" => Digest::SHA256.hexdigest(payload) }, "pkcs7" => pkcs7 }
          cursor += (length + 7) & ~7
        end
        raise Error, "Invalid certificate padding." unless cursor == @start + @size
        limits << "PKCS#7 fields are decoded structurally; cryptographic validity remains unobserved."
      else
        limits.unshift("IMAGE_DIRECTORY_ENTRY_SECURITY is absent. That is not proof the image is unsigned in every catalog or overlay sense.")
      end
      packets = entries.filter_map { |e| e["pkcs7"] }
      limits << "Only certificate names, validity dates and digests are reported. Signer attributes are omitted." if packets.any?
      @common.merge("image_base" => "0x#{@base.to_s(16)}", "table" => table, "entries" => entries,
        "coverage" => { "status" => packets.empty? ? "complete" : "partial", "examined_entries" => entries.size,
          "certificates" => packets.sum { |p| p["certificates"].length } }, "limitations" => limits)
    end

    private

    def location(offset, size) = { "offset" => offset, "bytes" => size }

    def certificate_names(payload)
      require "openssl"
      raise Error, "Expected a DER certificate packet up to 4 MiB." unless payload.size <= 4 << 20 && payload.getbyte(0) == 0x30
      packet = OpenSSL::PKCS7.new(payload)
      raise Error, "Expected signed data." unless packet.type == :signed
      certificates = Array(packet.certificates)
      raise Error, "Too many certificates." if certificates.size > 64
      { "certificates" => certificates.map do |cert|
        { "der_sha256" => Digest::SHA256.hexdigest(cert.to_der), "subject" => cert.subject.to_s,
          "issuer" => cert.issuer.to_s, "not_before" => cert.not_before.utc.iso8601, "not_after" => cert.not_after.utc.iso8601 }
      end }
    rescue OpenSSL::OpenSSLError, ArgumentError
      raise Error, "Invalid PKCS#7 packet."
    end

    def describe(start, finish)
      bytes = @bytes.byteslice(start...finish)
      sample = bytes.byteslice(0, 4096)
      format = Analysis.detect("", sample)
      format = "unrecognized" if format == "file"
      { "role" => "other", "offset" => start, "size" => bytes.size, "sha256" => Digest::SHA256.hexdigest(bytes),
        "prefix_hex" => bytes.byteslice(0, 16).unpack1("H*"), "leading_format" => format,
        "entropy" => { "window_bytes" => 4096, "sampled_bytes" => sample.size,
          "shannon_bits" => Entropy.compute(sample.each_byte.tally, sample.size) } }
    end
  end
end
