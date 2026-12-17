module Rea
  module Darwin
    class Image
      attr_reader :slices, :selected, :format, :bytes

      def initialize(bytes, architecture: nil)
        @bytes = bytes
        header = Native.header(bytes)
        @format = header&.fetch("format", nil)
        raise Error, "Choose a Mach-O file." unless %w[mach-o mach-o-universal].include?(@format)
        @slices = if universal?
          stride = bytes.unpack1("N") == 0xcafebabe ? 20 : 32
          header["slices"].map.with_index do |slice, i|
            cpu, subtype = bytes.unpack("@#{8 + i * stride}N2")
            exponent = bytes.unpack1("@#{8 + i * stride + (stride == 20 ? 16 : 24)}N")
            raise Error, "Invalid slice alignment." unless exponent <= 31 && (slice["offset"] % (1 << exponent)).zero?
            item = thin(slice["offset"], slice["length"])
            unless [cpu, subtype] == item.values_at("machine", "subtype")
              raise Error, "Universal Mach-O slice identity mismatch."
            end
            item.merge("alignment" => 1 << exponent)
          end
        else
          [thin(0, bytes.size)]
        end
        @slices.sort_by { |slice| slice["offset"] }.each_cons(2) do |a, b|
          raise Error, "Overlapping Mach-O slices." if a["offset"] + a["size"] > b["offset"]
        end
        cpu = RbConfig::CONFIG["host_cpu"]
        if architecture
          choices = @slices.select { |slice| slice["name"] == architecture }
          raise Error, "Select exactly one matching architecture." unless choices.one?
          @selected = choices.first
        else
          @selected = @slices.find { |slice| slice["name"] == cpu } || @slices.first
        end
      end

      def universal?
        format == "mach-o-universal"
      end

      def subject(path, sha)
        value = Evidence.subject(path, sha, format, selected["name"])
        if universal?
          value["identity"]["selection"] = { "kind" => "universal-slice", "offset" => selected["offset"],
            "size" => selected["size"], "cpu_type" => selected["machine"], "cpu_subtype" => selected["subtype"] }
        end
        value
      end

      def locations
        return [] unless universal?
        slices.map { |slice| { "kind" => "file-offset-range", "start" => slice["offset"], "end" => slice["offset"] + slice["size"] } }
      end

      def architectures
        rows = slices.map do |slice|
          name = slice["name"]
          cpu = slice["architecture"].upcase
          subtype = if name == "x86_64" then "X86_ALL"
          elsif %w[arm64e x86_64h].include?(name) then name.upcase
          elsif (slice["subtype"] & 0xffffff).zero? then "#{cpu}_ALL"
          else slice["subtype"].to_s
          end
          { "name" => name, "hidden" => false, "cpu_type" => universal? ? "CPU_TYPE_#{cpu}" : nil,
            "cpu_subtype" => universal? ? "CPU_SUBTYPE_#{subtype}" : nil, "file_offset" => universal? ? slice["offset"] : nil,
            "size" => universal? ? slice["size"] : nil, "alignment" => slice["alignment"] }
        end
        Darwin.coverage(rows)
      end

      private

      def thin(offset, size)
        # Read only the fixed header here. Slice offsets are validated before accessing load commands.
        head = @bytes.byteslice(offset, [size, 32].min)
        header = Native.header(head)
        raise Error, "Unsupported Mach-O slice." unless header && header["format"] == "mach-o" && header["architecture"]
        little = header["byte_order"] == "little"
        header_bytes = header["bits"] == 64 ? 32 : 28
        command_bytes, flags = head.unpack(little ? "@20V2" : "@20N2")
        unless header_bytes + command_bytes <= size && header["load_commands"] <= [command_bytes / 8, 65_536].min
          raise Error, "Invalid load command span."
        end
        name = header["architecture"]
        subtype = header["subtype"] & 0xffffff
        name = "arm64e" if name == "arm64" && subtype == 2
        name = "x86_64h" if name == "x86_64" && subtype == 8
        header.merge("name" => name, "offset" => offset, "size" => size,
          "header_bytes" => header_bytes, "command_bytes" => command_bytes, "flags" => flags)
      end
    end
  end
end
