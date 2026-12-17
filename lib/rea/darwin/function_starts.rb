module Rea
  module Darwin
    class FunctionStarts
      PROVIDER = { "id" => "rea-macho-function-starts", "name" => "REA Mach-O function-start parser", "version" => "1" }.freeze
      DEFAULTS = { "max_file_bytes" => 64 << 20, "max_entries" => 2 << 20, "kind" => "all", "offset" => 0, "limit" => 64 }.freeze
      KINDS = %w[unknown DICE_KIND_DATA JUMP_TABLE8 JUMP_TABLE16 JUMP_TABLE32 ABS_JUMP_TABLE32].freeze
      COUNTERS = %w[duplicate_commands mis_sized_commands outside_linkedit truncated_commands uleb_truncated
                    uleb_overflow non_monotonic out_of_text missing_text_anchor text_not_at_header unterminated_starts
                    trailing_nonzero data_trailing_bytes section_crossings unsorted_data unmapped_data zero_length_data].freeze

      def initialize(bytes, args)
        @params = DEFAULTS.merge(args)
        @kind, @offset, @limit = @params.values_at("kind", "offset", "limit")
        raise Error, "Select all, starts or data." unless %w[all starts data].include?(@kind)
        { "max_file_bytes" => 64..(512 << 20), "max_entries" => 1..(16 << 20), "max_structure_bytes" => 1..(16 << 20),
          "offset" => 0..0xffffffff, "limit" => 0..4096 }.each do |key, range|
          next unless @params.key?(key)
          raise Error, "Invalid #{key}." unless @params[key].is_a?(Integer) && range.cover?(@params[key])
        end
        @image = Image.new(bytes, architecture: args["architecture"])
        if @image.universal? && !args["architecture"]
          raise Error, "Select an architecture for a universal Mach-O."
        end
        @slice = @image.selected
        @budget = @params["max_file_bytes"]
        @table_size = @image.universal? ? 8 + @image.slices.size * (bytes.unpack1("N") == 0xcafebabe ? 20 : 32) : 0
        admit(@slice["header_bytes"] + @slice["command_bytes"] + @table_size)
        if @slice["command_bytes"] > @params.fetch("max_structure_bytes", 16 << 20)
          raise Error, "Load commands exceed the structure budget."
        end
        @segments, @commands = MachO.new(@image).layout
        @sections = @segments.flat_map { |segment| segment.dig("sections", "items") }.sort_by { |s| s["address"].hex }
        @text = @segments.find { |segment| segment["name"] == "__TEXT" }
        @header = @segments.find { |segment| segment["file_offset"].zero? && segment["file_size"].positive? }
        @executable = @segments.filter_map do |segment|
          next unless segment.dig("initial_permissions", "execute")
          start = segment["vm_address"].hex
          [start, start + segment["vm_size"]]
        end.sort.reverse
        @coverage = COUNTERS.to_h { |name| [name, 0] }
        @locations = []
        @limitations = [
          "A missing LC_FUNCTION_STARTS does not prove the image has no function starts.",
          "A missing LC_DATA_IN_CODE does not prove those bytes are instructions.",
          "This reader does not disassemble and does not execute the image."
        ]
      end

      def evidence(path, sha)
        @params["path"] = path
        @locations << { "kind" => "artifact-path", "path" => path }
        starts, start_bytes = table("LC_FUNCTION_STARTS")
        data, data_bytes = table("LC_DATA_IN_CODE")
        @data_count = data_bytes.size / 8
        raise Error, "Too many data-in-code entries." if @data_count > @params["max_entries"]
        data_entries = data_rows(data_bytes)
        start_entries = start_rows(start_bytes, data_entries)
        @coverage["status"] = @coverage.values.any?(&:positive?) ? "partial" : "complete"
        @coverage.merge!("total_starts" => @start_count, "total_data_in_code" => @data_count)
        page = @params.slice("kind", "offset", "limit")
        [["starts", start_entries.size, @start_count], ["data", data_entries.size, @data_count]].each do |name, returned, total|
          next_index = @offset + returned
          page["returned_#{name}"] = returned
          page["total_#{name}"] = total
          page["next_#{name}_offset"] = included?(name) && next_index < total ? next_index : nil
        end
        result = { "artifact" => { "path" => path, "sha256" => sha, "bytes" => @image.bytes.size },
          "format" => "macho", "architecture" => @slice["name"], "bits" => @slice["bits"], "byte_order" => @slice["byte_order"],
          "function_starts" => starts, "data_in_code" => data, "coverage" => @coverage, "page" => page,
          "starts" => start_entries, "data_in_code_entries" => data_entries, "limitations" => @limitations.uniq }
        if @image.universal?
          result["selected_slice"] = { "kind" => "macho-selected-image-v1", "container" => "fat",
            "offset" => @slice["offset"], "byte_length" => @slice["size"], "cpu_type" => @slice["machine"],
            "cpu_subtype" => @slice["subtype"], "container_table_sha256" => Digest::SHA256.hexdigest(@image.bytes.byteslice(0, @table_size)) }
        end
        subject = Evidence.subject(path, sha, @image.format, @slice["name"])
        Evidence.create(subject, "inspect_macho_function_starts", result, provider: PROVIDER, parameters: @params,
          confidence: "observed", locations: @locations, limitations: result["limitations"], caller_input_path: path)
      end

      private

      def included?(name)
        @kind == "all" || @kind == name
      end

      def admit(count)
        @budget -= count
        raise Error, "Mach-O metadata exceeds max_file_bytes." if @budget.negative?
      end

      def issue(key, message)
        @limitations << message if @coverage[key].zero?
        @coverage[key] += 1
      end

      def table(kind)
        commands = @commands.select { |command| command["kind"] == kind }
        record = { "status" => "absent", "dataoff" => nil, "datasize" => nil, "file_offset" => nil, "in_linkedit" => nil }
        return [record, "".b] if commands.empty?
        issue("duplicate_commands", "#{kind} is declared more than once. Only its first command was read.") if commands.size > 1
        offset, size, command_size = commands.first["fields"].values_at("dataoff", "datasize", "cmdsize")
        issue("mis_sized_commands", "#{kind} cmdsize is not 16.") if command_size != 16
        inside = @segments.any? do |s|
          s["name"] == "__LINKEDIT" && offset >= s["file_offset"] && offset + size <= s["file_offset"] + s["file_size"]
        end
        issue("outside_linkedit", "#{kind} data is not in the __LINKEDIT segment.") unless inside
        start = @slice["offset"] + offset
        available = (@slice["size"] - offset).clamp(0, size)
        issue("truncated_commands", "#{kind} extends past the file.") if available < size
        admit(available)
        @locations << { "kind" => "file-offset-range", "start" => start, "end" => start + available } if available.positive?
        record.merge!("status" => "present", "dataoff" => offset, "datasize" => size, "file_offset" => start, "in_linkedit" => inside)
        [record, @image.bytes.byteslice(start, available) || "".b]
      end

      def section_at(address)
        return unless address
        end_index = @sections.bsearch_index { |s| s["address"].hex > address } || @sections.size
        section = @sections[end_index - 1] if end_index.positive?
        section if section && address < section["address"].hex + section["size"]
      end

      def start_rows(bytes, data)
        @start_count = 0
        return [] if bytes.empty?
        unless @text
          issue("missing_text_anchor", "LC_FUNCTION_STARTS has no __TEXT segment to anchor its deltas.")
          return []
        end
        issue("text_not_at_header", "The __TEXT segment and header addresses differ.") unless @header == @text
        rows = []
        pending = data.select { |item| item["vmaddr"] }.sort_by { |item| -item["vmaddr"].hex }
        previous = nil
        address = @text["vm_address"].hex
        shift = delta = 0
        bytes.each_byte.with_index do |byte, i|
          if shift == 63 && byte > 1
            issue("uleb_overflow", "LC_FUNCTION_STARTS ULEB128 delta does not fit in 64 bits.")
            return rows
          end
          delta |= (byte & 127) << shift
          if byte >= 128
            issue("uleb_truncated", "LC_FUNCTION_STARTS ended inside a ULEB128 delta.") if i + 1 == bytes.size
            shift += 7
            next
          end
          if delta.zero?
            issue("trailing_nonzero", "Bytes after the LC_FUNCTION_STARTS terminator are not zero.") if bytes.byteslice(i + 1..).count("^\0") > 0
            break
          end
          raise Error, "Too many function start and data entries." if @start_count + @data_count >= @params["max_entries"]
          address += delta
          @executable.pop while @executable.any? && @executable.last.last <= address
          issues = []
          if address >= 2**64
            issue("non_monotonic", "LC_FUNCTION_STARTS address wrapped. Later deltas were not decoded.")
            issues << "wrapped"
            address %= 2**64
          elsif @executable.empty? || address < @executable.last.first
            issue("out_of_text", "A function start is outside every executable segment. Later deltas were not decoded.")
            issues << "out_of_text"
          end
          pending.pop["owner"] = previous while pending.any? && pending.last["vmaddr"].hex < address
          previous = { "index" => @start_count, "vmaddr" => "0x#{address.to_s(16)}" } if pending.any?
          if included?("starts") && @start_count >= @offset && rows.size < @limit
            rows << { "index" => @start_count, "vmaddr" => "0x#{address.to_s(16)}", "section" => section_at(address)&.fetch("name"), "issues" => issues }
          end
          @start_count += 1
          break if issues.any?
          shift = delta = 0
          issue("unterminated_starts", "LC_FUNCTION_STARTS ends without its zero terminator.") if i + 1 == bytes.size
        end
        pending.each { |item| item["owner"] = previous }
        rows
      end

      def data_rows(bytes)
        issue("data_trailing_bytes", "LC_DATA_IN_CODE has trailing bytes shorter than one 8-byte entry.") unless (bytes.size % 8).zero?
        order = @slice["byte_order"] == "little" ? "Vvv" : "Nnn"
        previous = -1
        rows = []
        @data_count.times do |index|
          offset, length, raw = bytes.unpack("@#{index * 8}#{order}")
          address = @header["vm_address"].hex + offset if @header
          section = section_at(address)
          issues = []
          if offset <= previous
            issue("unsorted_data", "data-in-code offsets are not strictly increasing.")
            issues << "out_of_order"
          end
          previous = offset
          if length.zero?
            issue("zero_length_data", "A data-in-code entry has length 0.")
            issues << "zero_length"
          end
          if !section || address + length > section["address"].hex + section["size"]
            issue("section_crossings", "A data-in-code entry is not contained in one section.")
            issues << "crosses_section"
          end
          if !address
            issue("unmapped_data", "Data-in-code offset could not be mapped.")
            issues << "unmapped"
          end
          next unless included?("data") && index >= @offset && rows.size < @limit
          rows << { "index" => index, "offset" => offset, "vmaddr" => address && "0x#{address.to_s(16)}", "length" => length,
            "kind" => raw.between?(1, 5) ? KINDS[raw] : raw, "section" => section&.fetch("name"), "owner" => nil, "issues" => issues }
        end
        rows
      end
    end
  end
end
