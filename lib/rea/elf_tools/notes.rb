module Rea
  module ElfTools
    class Image
      GNU_TYPES = %w[unknown gnu_abi_tag gnu_hwcap gnu_build_id gnu_gold_version gnu_property].freeze
      OS_NAMES = %w[linux hurd solaris freebsd netbsd syllable nacl].freeze
      FDO_TYPES = { 0xcafe1a7e => "fdo_packaging_metadata", 0x407c0c0a => "fdo_dlopen_metadata" }.freeze

      def notes
        scan
        restrictions = ["This workflow does not execute the image, resolve runtime notes, or verify GNU build-id uniqueness against package catalogs."]
        if @tables.empty?
          restrictions.unshift("No PT_NOTE program header or SHT_NOTE section was declared. That is not proof the image never carried notes in another container or overlay.")
        else
          restrictions << "PT_NOTE and SHT_NOTE are examined independently; the same file range may appear twice when both tables declare it."
        end
        restrictions.concat(@name_limitations)
        if @entries.any? { |row| row.dig("fdo", "metadata") }
          restrictions << "FDO packaging and dlopen metadata are unverified producer declarations."
        end
        { "tables" => @tables, "entries" => @entries, "limitations" => restrictions,
          "coverage" => { "status" => "complete", "examined_tables" => @tables.size, "examined_entries" => @entries.size } }
      end

      def build_id
        scan
        sources = @entries.filter_map do |row|
          hex = row.dig("gnu", "build_id_hex")
          next unless hex
          { "hex" => hex, "table_kind" => row["table_kind"], "table_index" => row["table_index"],
            "note" => row["location"], "descriptor" => row.dig("descriptor", "location") }
        end
        oversized = sources.reject! { |row| row["hex"].bytesize > 512 }
        ids = sources.map { |row| row["hex"] }.uniq
        status, reason = if oversized
          %w[unknown build_id_exceeds_limit]
        elsif ids.size > 1
          %w[conflict multiple_build_ids]
        else
          [ids.empty? ? "absent" : "observed", nil]
        end
        { "status" => status, "hex" => status == "observed" ? ids.first : nil, "ids" => ids, "sources" => sources, "reason" => reason }
      end

      private

      def scan
        @tables, @entries = [], []
        @text = [@bytes.bytesize, 16 << 20].min
        @fdo_bytes = 65_536
        @hashed = @bytes.bytesize
        @digests = {}
        @programs.each { |item| note_table("program", item) }
        @sections.each { |item| note_table("section", item) if item[:type] == 7 }
      end

      def note_table(kind, item)
        raise Error, "Compressed ELF note sections require the compatibility engine." if item[:compressed]
        raise Error, "ELF note table exceeds image." unless backed?(item)
        raise Error, "Too many ELF note tables." if @tables.size >= 4096
        start, size = item.values_at(:offset, :size)
        align = item[:align] == 8 ? 8 : 4
        @tables << { "kind" => kind, "index" => item[:index], "name" => item[:name],
          "location" => location(start, size), "alignment" => align }
        at, stop = start, start + size
        while at + 12 <= stop
          raise Error, "ELF notes exceed max_entries." if @entries.size >= @limits["max_entries"]
          namesz, descsz, type = @bytes.unpack("#{@int}3", offset: at)
          descriptor = at + (12 + namesz + align - 1).div(align) * align
          following = descriptor + (descsz + align - 1).div(align) * align
          raise Error, "Truncated ELF note." if following > stop
          charge(2 * namesz)
          raw = @bytes.byteslice(at + 12, namesz)
          owner = latin(raw.partition("\0").first)
          charge(owner.length)
          raise Error, "Core notes are outside this metadata reader." if owner == "CORE"
          body = @bytes.byteslice(descriptor, descsz)
          digest = @digests[[descriptor, descsz]] ||= begin
            raise Error, "ELF note descriptors exceed image allowance." if (@hashed -= descsz).negative?
            Digest::SHA256.hexdigest(body)
          end
          type_name = case owner
          when "GNU" then GNU_TYPES[type]
          when "Android" then "android_ident" if type == 1
          when "FDO" then FDO_TYPES[type]
          end
          @entries << { "index" => @entries.size, "table_kind" => kind, "table_index" => item[:index],
            "location" => location(at, following - at), "namesz" => namesz, "descsz" => descsz, "type" => type,
            "type_name" => type_name || "unknown", "owner" => owner, "owner_bytes_hex" => raw.unpack1("H*"),
            "descriptor" => { "location" => location(descriptor, descsz), "bytes" => descsz,
              "sha256" => digest, "hex" => descsz <= 64 ? body.unpack1("H*") : nil },
            "gnu" => owner == "GNU" ? gnu(type, body) : nil, "core" => nil,
            "android" => type_name == "android_ident" ? android(body) : nil,
            "fdo" => type_name&.start_with?("fdo_") ? fdo(type_name, body) : nil }
          at = following
        end
        raise Error, "Invalid trailing ELF note bytes." unless @bytes.byteslice(at, stop - at).each_byte.all?(&:zero?)
      end

      def charge(amount)
        raise Error, "ELF notes exceed text allowance." if (@text -= amount).negative?
      end

      def gnu(type, body)
        result = { "build_id_hex" => nil, "abi_tag" => nil, "gold_version" => nil }
        case type
        when 1
          if body.bytesize == 16
            os, major, minor, subminor = body.unpack("#{@int}4")
            result["abi_tag"] = { "os" => os, "os_name" => OS_NAMES[os], "major" => major, "minor" => minor, "subminor" => subminor }
          end
        when 3
          charge(body.bytesize * 2)
          result["build_id_hex"] = body.unpack1("H*") unless body.empty?
        when 4
          size = body.bytesize
          size -= 1 while size.positive? && body.getbyte(size - 1).zero?
          charge(size)
          result["gold_version"] = latin(body.byteslice(0, size))
        end
        result
      end

      def android(body)
        return unless body.bytesize == 4 || body.bytesize >= 132
        if body.bytesize >= 132
          version, build = [4, 68].map do |at|
            slot = body.byteslice(at, 64)
            return unless slot.match?(/\A[ -~]*\x00+\z/)
            slot.partition("\0").first
          end
        end
        { "android_api" => body.unpack1(@int), "ndk_version" => version, "ndk_build_number" => build }
      end

      def fdo(type, body)
        issue = lambda { |message| { "metadata" => nil, "issue" => message } }
        if body.bytesize > @fdo_bytes
          return issue.call("FDO metadata exceeds the report's 64 KiB descriptor decode allowance.")
        end
        @fdo_bytes -= body.bytesize
        text, terminator, tail = body.partition("\0")
        return issue.call("FDO metadata is not NUL-terminated.") if terminator.empty?
        return issue.call("FDO metadata has non-NUL bytes after its terminator.") unless tail.each_byte.all?(&:zero?)
        return issue.call("FDO metadata is not valid UTF-8.") unless text.force_encoding("UTF-8").valid_encoding?
        data = JSON.parse(text, allow_duplicate_key: false, max_nesting: 64)
        if type == "fdo_packaging_metadata"
          return issue.call("FDO packaging metadata must be a JSON object.") unless data.is_a?(Hash)
        elsif !data.is_a?(Array) || !data.all?(Hash)
          return issue.call("FDO dlopen metadata must be a JSON array of objects.")
        end
        JSON.generate(data, rfc8785: true)
        { "metadata" => data, "issue" => nil }
      rescue JSON::NestingError
        issue.call("FDO metadata exceeds the Evidence JSON nesting allowance.")
      rescue JSON::JSONError => e
        issue.call(e.message.include?("duplicate key") ? "FDO metadata repeats a JSON object member." : "FDO metadata could not be represented as exact JSON.")
      end
    end
  end
end
