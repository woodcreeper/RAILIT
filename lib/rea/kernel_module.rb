require_relative "elf_tools"

module Rea
  class KernelModule < ElfTools::Image
    NAMES = %w[inspect_kernel_module].freeze
    PROVIDER = { "id" => "rea-kernel-module", "name" => "REA kernel module parser", "version" => "1" }.freeze
    LIMITS = {
      "max_file_bytes" => [64 << 20, 64, 512 << 20], "max_structure_bytes" => [16 << 20, 64, 512 << 20],
      "max_entries" => [8192, 1, 65_536], "max_modinfo_key_bytes" => [256, 1, 512 << 20],
      "max_modinfo_value_bytes" => [4096, 1, 512 << 20]
    }.freeze
    MAGIC = "~Module signature appended~\n"
    LIMITATIONS = [
      "This workflow does not execute the module, resolve imported symbols, or validate an appended signature.",
      "struct module in .gnu.linkonce.this_module is kernel-version specific and is not decoded.",
      "struct kernel_symbol records in __ksymtab* use kernel-version-specific PREL32 or pointer relocations that are not resolved, so decoded __ksymtab_strings are not assigned symbol, namespace, or GPL-visibility roles.",
      "__kcrctab and __kcrctab_gpl retain stored ranges and digests without interpreting their unproven CRC or relocation layout.",
      "Both classic __versions and CONFIG_EXTENDED_MODVERSIONS (__version_ext_names paired with __version_ext_crcs u32 CRCs) are decoded; their absence in this ELF image does not prove another container or kernel config lacks symbol versioning.",
      "Metadata strings use a byte-preserving Latin1 projection; their original text encoding is unobserved."
    ].freeze

    def self.call(name, args)
      path = Rea.path(args.fetch("path"))
      limits = LIMITS.to_h do |key, (default, min, max)|
        value = args.fetch(key, default)
        raise Error, "Invalid #{key}." unless value.is_a?(Integer) && value.between?(min, max)
        [key, value]
      end
      image = new(path, limits)
      params = limits.merge("path" => path)
      params.delete("max_structure_bytes") unless args.key?("max_structure_bytes")
      image.report(name, params, args["path"])
    end

    def report(name, params, caller_path)
      raise Error, "Expected an uncompressed relocatable ELF kernel module." unless @header["type"] == 1
      raise Error, "Incomplete ELF section names." if @name_limitations.any?
      @limitations = LIMITATIONS.dup
      @index = @sections.group_by { |section| section[:name] }
      @returned = @scanned = 0
      @remaining = 32 << 20
      @locations = [{ "kind" => "artifact-path", "path" => params["path"] }]
      info = modinfo
      classic = versions
      extended = extended_versions
      this_module = marker(".gnu.linkonce.this_module", layout: true)
      init = marker(".init.text")
      exit_text = marker(".exit.text")
      symbols = symbol_tables
      @limitations << "No .modinfo section was declared." if info["status"] == "absent"
      @limitations << "No __versions section was declared." if classic["status"] == "absent"
      result = @header.merge("applicability" => "applicable", "compression" => nil, "next_probe" => nil,
        "modinfo" => info, "versions" => classic, "extended_versions" => extended, "this_module" => this_module,
        "init_text" => init, "exit_text" => exit_text, "ksymtab" => symbols, "signature" => signature,
        "coverage" => { "status" => @partial ? "partial" : "complete", "examined_entries" => @returned },
        "limitations" => @limitations)
      subject = Evidence.subject(params["path"], @header.dig("artifact", "sha256"), "elf", ElfTools::ARCHITECTURES[@header["machine"]])
      Evidence.create(subject, name, result, parameters: params, caller_input_path: caller_path, provider: PROVIDER,
        confidence: "observed", locations: @locations, limitations: @limitations)
    end

    private

    def span(offset, size)
      @locations << { "kind" => "file-offset-range", "start" => offset, "end" => offset + size }
      location(offset, size)
    end

    def count(amount = 1, retained: true)
      raise Error, "Exceeded max_entries." if (@scanned += amount) > @limits["max_entries"]
      @returned += amount if retained
    end

    def reserve(length)
      raise Error, "Kernel metadata exceeds 32 MiB of retained text." if (@remaining -= length).negative?
    end

    def named(label)
      items = @index.fetch(label, [])
      if items.size > 1
        @partial = true
        @limitations << "Multiple #{label} sections are declared; the first is examined."
      end
      items.first
    end

    def failure(row, reason, status = "malformed")
      @partial = true
      row.merge!("status" => status, "reason" => reason)
    end

    def stored(label, prefix)
      row = { "status" => "absent", "location" => nil, "sha256" => nil, "entries" => [], "reason" => nil }
      section = named(label)
      return row unless section
      unless backed?(section)
        return failure(row, "#{prefix}_not_file_backed")
      end
      at, size = section.values_at(:offset, :size)
      bytes = @bytes.byteslice(at, size)
      row.merge!("status" => "present", "location" => span(at, size), "sha256" => Digest::SHA256.hexdigest(bytes))
      if section[:compressed]
        @limitations << "#{label} is stored compressed and is not inflated." unless %w[.modinfo __versions].include?(label)
        failure(row, "#{prefix}_compressed", "unsupported")
      else
        yield row, bytes, at
      end
      row
    end

    def each_string(bytes, keep_empty: 0)
      index = at = 0
      while at < bytes.bytesize
        if index >= keep_empty && bytes.getbyte(at).zero?
          at = bytes.index(/[^\0]/, at)
          break unless at
        end
        ending = bytes.index("\0", at)
        finish = ending ? ending + 1 : bytes.bytesize
        yield index, at, bytes.byteslice(at, finish - at), !ending.nil?
        index += 1
        at = finish
      end
    end

    def raw_hex(raw)
      return if raw.bytesize > 4096
      reserve(raw.bytesize * 2)
      raw.unpack1("H*")
    end

    def entry(index, reason)
      @partial = true if reason
      { "index" => index, "status" => reason ? "malformed" : "observed", "reason" => reason }
    end

    def modinfo
      stored(".modinfo", "modinfo_section") do |row, bytes, start|
        largest = Hash.new(0)
        each_string(bytes) do |i, offset, raw, terminated|
          count
          key, equals, value = raw.delete_suffix("\0").partition("=")
          reason = "unterminated_modinfo_entry" unless terminated
          reason ||= "modinfo_missing_separator" if equals.empty?
          reason ||= "modinfo_empty_key" if key.empty?
          fields = { "key" => nil, "value" => nil }
          omitted = []
          unless equals.empty?
            { "key" => key, "value" => value }.each do |field, text|
              next if field == "key" && text.empty?
              if text.bytesize > @limits["max_modinfo_#{field}_bytes"]
                omitted << field
                largest[field] = [largest[field], text.bytesize].max
              else
                reserve(text.bytesize * 2)
                fields[field] = latin(text)
              end
            end
          end
          row["entries"] << entry(i, reason).merge(fields, "location" => span(start + offset, raw.bytesize),
            "raw_sha256" => Digest::SHA256.hexdigest(raw), "raw_hex" => raw_hex(raw), "omitted_fields" => omitted)
        end
        row["omission_limits"] = largest.sort.map { |field, length| omission(field, length) } if largest.any?
      end
    end

    def omission(field, required)
      @partial = true
      key = "max_modinfo_#{field}_bytes"
      selected = @limits[key]
      default, min, max = LIMITS[key]
      @limitations << ".modinfo #{field} text exceeds #{key}=#{selected} bytes. Omitted fields keep their source range and digest; omission does not establish malformed syntax. Retry inspect_kernel_module with #{key} at least #{required}; modinfo.omission_limits records the control. Applies on the next call without a REA restart; input, entry and raw-hex budgets do not change."
      { "control_kind" => "parameter", "parameter" => key, "effective_value" => selected, "unit" => "bytes",
        "minimum" => min, "maximum" => max, "default_value" => default, "applies_at" => "next_call" }
    end

    def versions
      width = @large ? 8 : 4
      section = stored("__versions", "versions_section") do |row, bytes, start|
        next failure(row, "versions_size_not_multiple") unless bytes.bytesize % 64 == 0
        count(bytes.bytesize / 64)
        (bytes.bytesize / 64).times do |i|
          crc = bytes.unpack1(@word, offset: i * 64)
          name, nul, = bytes.byteslice(i * 64 + width, 64 - width).partition("\0")
          row["entries"] << entry(i, nul.empty? ? "version_name_unterminated" : nil).merge(
            "location" => span(start + i * 64, 64), "crc_hex" => crc.to_s(16).rjust(width * 2, "0"),
            "name" => nul.empty? ? nil : latin(name))
        end
      end
      section.merge("entry_bytes" => 64, "layout" => "#{@header['format']}_unsigned_long_name#{64 - width}")
    end

    def extended_versions
      names = crcs = nil
      left = stored("__version_ext_names", "version_ext_names") { |_, bytes| names = bytes }
      right = stored("__version_ext_crcs", "version_ext_crcs") { |_, bytes| crcs = bytes }
      [left, right].each do |row|
        row.delete("entries")
        row["count"] = nil
      end
      result = { "status" => "absent", "entry_crc_bytes" => 4, "names_section" => left, "crcs_section" => right,
        "entries" => [], "reason" => nil }
      return result if left["status"] == "absent" && right["status"] == "absent"
      if crcs && crcs.bytesize % 4 != 0
        @limitations << "__version_ext_crcs byte size (#{crcs.bytesize}) is not a multiple of 4; extended modversions were withheld."
        failure(right, "version_ext_crcs_size_not_multiple")
      elsif crcs
        right["count"] = crcs.bytesize / 4
      end
      if left["status"] == "absent" || right["status"] == "absent"
        missing, present = left["status"] == "absent" ? %w[names crcs] : %w[crcs names]
        @limitations << "__version_ext_#{present} is declared without __version_ext_#{missing}; CONFIG_EXTENDED_MODVERSIONS requires both sections."
      end
      %w[malformed unsupported].each do |status|
        failed = [left, right].find { |row| row["status"] == status }
        return failure(result, failed["reason"], status) if failed
      end
      return failure(result, "version_ext_#{missing}_missing") if missing
      expected = right["count"]
      count(expected, retained: false)
      pairs = []
      each_string(names, keep_empty: expected) do |i, at, raw, terminated|
        count(1, retained: false) if i >= expected
        pairs << [at, raw, terminated]
      end
      left["count"] = pairs.size
      if pairs.size != expected
        @limitations << "CONFIG_EXTENDED_MODVERSIONS count mismatch: __version_ext_names has #{pairs.size} entry/entries while __version_ext_crcs has #{expected} u32 CRC(s); paired entries were withheld."
        return failure(result, "version_ext_count_mismatch")
      end
      @returned += expected
      result["status"] = "present"
      pairs.each_with_index do |(at, raw, terminated), i|
        reason = "version_ext_name_unterminated" unless terminated
        reason ||= "version_ext_empty_name" if raw == "\0"
        omitted = terminated && raw.bytesize > 4097
        reserve(raw.bytesize * 2) unless reason || omitted
        result["entries"] << entry(i, reason).merge("crc_hex" => "%08x" % crcs.unpack1(@int, offset: i * 4),
          "crc_location" => span(right["location"]["offset"] + i * 4, 4),
          "name" => reason || omitted ? nil : latin(raw.delete_suffix("\0")),
          "name_location" => span(left["location"]["offset"] + at, raw.bytesize),
          "name_sha256" => Digest::SHA256.hexdigest(raw), "name_raw_hex" => raw_hex(raw), "omitted" => omitted)
      end
      omission_count("__version_ext_names", result["entries"])
      bad = result["entries"].count { |row| row["reason"] }
      @limitations << "#{bad} CONFIG_EXTENDED_MODVERSIONS entry/entries had empty or unterminated symbol names." if bad.positive?
      result
    end

    def marker(label, layout: false)
      section = named(label)
      result = { "status" => section ? "present" : "absent", "location" => nil }
      result.merge!(layout ? { "layout" => "unknown" } : { "bytes" => nil, "compressed" => nil })
      return result unless section
      unless backed?(section)
        @limitations << "#{label} is declared but not file-backed, so its size is unknown." unless layout
        @partial = true
        return result
      end
      result["location"] = span(section[:offset], section[:size])
      if layout
        if section[:compressed]
          result["status"] = "unsupported"
          @partial = true
        end
      else
        result.merge!("bytes" => section[:size], "compressed" => section[:compressed])
        if section[:compressed]
          @limitations << "#{label} is stored compressed. The reported size is the file-backed storage size; the decoded size is unknown."
        end
      end
      result
    end

    def omission_count(label, entries)
      omitted = entries.count { |item| item["omitted"] }
      return if omitted.zero?
      @partial = true
      @limitations << "#{omitted} #{label} entry/entries exceed 4096 bytes and had text omitted while retaining source range and SHA-256; omission does not establish malformed syntax."
    end

    def symbol_tables
      all = @sections.select { |section| section[:name]&.start_with?("__ksymtab") }
      backed = all.select { |section| backed?(section) }
      count(backed.size)
      ranges = backed.map do |section|
        label = section[:name] if section[:name].length <= 256
        @partial = true unless label
        { "name" => label, "location" => span(section[:offset], section[:size]), "compressed" => section[:compressed],
          "reason" => label ? nil : "ksymtab_name_exceeds_limit" }
      end
      strings = stored("__ksymtab_strings", "ksymtab_strings_section") do |row, bytes, start|
        each_string(bytes) do |i, at, raw, terminated|
          count
          omitted = terminated && raw.bytesize > 4097
          reserve(raw.bytesize * 2) if terminated && !omitted
          row["entries"] << entry(i, terminated ? nil : "ksymtab_string_unterminated").merge(
            "location" => span(start + at, raw.bytesize), "value" => terminated && !omitted ? latin(raw.delete_suffix("\0")) : nil,
            "omitted" => omitted, "raw_sha256" => Digest::SHA256.hexdigest(raw), "raw_hex" => raw_hex(raw))
        end
        omission_count("__ksymtab_strings", row["entries"])
        if row["entries"].last&.fetch("reason")
          @limitations << "__ksymtab_strings ended without a terminating NUL byte."
        end
      end
      if strings["status"] == "malformed"
        @limitations << "__ksymtab_strings is declared but not file-backed, so exported symbol strings could not be read."
      end
      result = { "status" => "observed", "sections" => ranges, "strings" => strings }
      %w[__kcrctab __kcrctab_gpl].each do |label|
        crc = stored(label, "kcrctab_section") do |row, _|
          @limitations << "#{label} layout is unproven: literal CRCs, native-width words and relative references are not distinguished."
          failure(row, "kcrctab_layout_unsupported", "unsupported")
        end
        @limitations << "#{label} is declared but not file-backed, so its stored bytes could not be read." if crc["status"] == "malformed"
        result[label.delete_prefix("__")] = crc.merge("entry_bytes" => nil)
      end
      if all.size != backed.size
        @partial = true
        @limitations << "#{all.size - backed.size} __ksymtab* section(s) are declared but not file-backed, so their ranges are unknown."
      end
      if @index.keys.any? { |name| name&.start_with?("__kcrctab") && !%w[__kcrctab __kcrctab_gpl].include?(name) }
        @limitations << "Additional __kcrctab* sections beyond __kcrctab and __kcrctab_gpl were declared and are not decoded."
      end
      result
    end

    def signature
      row = { "status" => "absent", "magic" => nil, "info" => nil, "pkcs7" => nil, "reason" => nil }
      unless @bytes.end_with?(MAGIC)
        @limitations << "No '~Module signature appended~' trailer was present. That is not proof the module is unsigned in another container."
        return row
      end
      at = @bytes.bytesize - MAGIC.bytesize - 12
      row["magic"] = span(at + 12, MAGIC.bytesize)
      algo, hash, type, signer, key, a, b, c, length = @bytes.unpack("C8N", offset: at)
      row["info"] = { "location" => span(at, 12), "algo" => algo, "hash" => hash, "id_type" => type,
        "signer_len" => signer, "key_id_len" => key, "pad" => [a, b, c], "sig_len" => length }
      if length >= at || (type == 2 && length.zero?)
        failure(row, "signature_length_inconsistent")
      elsif type != 2
        failure(row, "signature_id_type_not_pkcs7", "unsupported")
      elsif [algo, hash, signer, key, a, b, c].any?(&:positive?)
        failure(row, "signature_parameters_nonzero")
      else
        row["status"] = "present"
        row["pkcs7"] = { "location" => span(at - length, length),
          "sha256" => Digest::SHA256.hexdigest(@bytes.byteslice(at - length, length)) }
        @limitations << "PKCS#7 bytes are identified by the module_signature trailer and hashed. Certificate chain, signer, and digest coverage are unobserved."
        return row
      end
      @limitations << "The appended signature trailer was not accepted as an unvalidated PKCS#7 range."
      row
    end
  end
end
