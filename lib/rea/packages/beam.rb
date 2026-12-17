module Rea
  module Packages
    class Beam < Reader
      NAME = "REA Erlang BEAM reader"
      FILE_BYTES = [64 << 20, 512 << 20, 16].freeze
      LIMITATIONS = [
        "This workflow does not execute BEAM bytecode, inflate LitT literals, or decode Attr/CInf external-term payloads.",
        "Atom names are structural table entries; they do not authenticate the originating compiler or module checksum."
      ].freeze

      def parse(bytes)
        @args["max_file_bytes"] ||= FILE_BYTES.first
        @args["max_chunks"] = limit("max_chunks", 64, 256)
        @args["max_atoms"] = limit("max_atoms", 4096, 65_536)
        @rows = @args["max_table_rows"] = limit("max_table_rows", 65_536, 1 << 20)
        magic, size, type = bytes.unpack("a4Na4")
        unless magic == "FOR1" && type == "BEAM" && size.between?(4, bytes.bytesize - 8)
          raise Error, "Expected an Erlang BEAM form."
        end
        stop = 8 + size
        @ranges = [[0, stop]]
        @remaining = 64 << 20
        trailing = bytes.bytesize - stop
        if trailing.positive?
          @limitations << "The declared FOR1 form ends at offset #{stop}; #{trailing} trailing #{trailing == 1 ? 'byte was' : 'bytes were'} not examined."
        end
        @payloads = {}
        chunks = []
        at = 12
        while at < stop
          raise Error, "Exceeded max_chunks." if chunks.size >= @args["max_chunks"]
          raise Error, "Truncated BEAM chunk." if stop - at < 8
          name, length = bytes.unpack("a4N", offset: at)
          name = name.force_encoding("ISO-8859-1").encode("UTF-8")
          offset = at + 8
          ending = offset + length + (-length % 4)
          raise Error, "BEAM chunk exceeds form." if ending > stop
          data = bytes.byteslice(offset, length)
          @payloads[name] = data if %w[AtU8 Atom ExpT ImpT FunT Code].include?(name)
          @code_offset = offset if name == "Code"
          chunks << { "name" => name, "index" => chunks.size, "location" => { "offset" => at, "bytes" => ending - at },
            "payload" => { "location" => { "offset" => offset, "bytes" => length }, "bytes" => length,
              "sha256" => Digest::SHA256.hexdigest(data) } }
          at = ending
        end
        @atoms = atoms
        exports, imports, lambdas = %w[ExpT ImpT FunT].map { |name| table(name) }
        { "form" => { "location" => { "offset" => 0, "bytes" => stop }, "size" => size }, "chunks" => chunks,
          "atoms" => @atoms, "atom_encoding" => @encoding, "module" => atom(1),
          "exports" => exports, "imports" => imports, "lambdas" => lambdas, "code" => code,
          "coverage" => { "status" => @limitations == LIMITATIONS ? "complete" : "partial",
            "examined_chunks" => chunks.size, "atoms" => @atoms&.size || 0, "trailing_bytes" => trailing } }
      end

      private

      def tail(name, extra)
        return unless extra.positive?
        @limitations << "The selected #{name} table has #{extra} trailing #{extra == 1 ? 'byte that was' : 'bytes that were'} not examined."
      end

      def atoms
        format = @payloads["AtU8"].to_s.empty? && @payloads["Atom"] ? "Atom" : "AtU8"
        data = @payloads[format]
        return unless data
        @encoding = format == "Atom" ? "latin1" : "utf8"
        count = data.unpack1(format == "Atom" ? "N" : "l>")
        raise Error, "Truncated BEAM atom table." unless count
        raise Error, "Exceeded max_atoms." if count.abs > @args["max_atoms"]
        at = 4
        result = Array.new(count.abs) do |index|
          length, at = atom_length(data, at, count.negative?)
          raise Error, "Truncated BEAM atom." if length > data.bytesize - at
          name = data.byteslice(at, length)
          at += length
          name.force_encoding(format == "Atom" ? "ISO-8859-1" : "UTF-8")
          raise Error, "Invalid BEAM atom text." unless name.valid_encoding?
          { "index" => index + 1, "name" => name.encode("UTF-8") }
        end
        tail(format, data.bytesize - at)
        result
      end

      def atom_length(data, at, compact)
        first = data.getbyte(at)
        raise Error, "Truncated BEAM atom." unless first
        at += 1
        return [first, at] unless compact
        raise Error, "Invalid BEAM atom tag." unless (first & 7).zero?
        return [first >> 4, at] if (first & 8).zero?
        short = (first & 16).zero?
        size = short ? 1 : (first >> 5) + 2
        raise Error, "Invalid BEAM atom size." if size > 8 || size > data.bytesize - at
        value = short ? first >> 5 : 0
        size.times { |i| value = (value << 8) | data.getbyte(at + i) }
        [value, at + size]
      end

      def atom(index)
        value = @atoms&.dig(index - 1, "name") if index.positive?
        raise Error, "BEAM table exceeds report allowance." if (@remaining -= 64 + value.to_s.bytesize).negative?
        value
      end

      def table(name)
        data = @payloads[name]
        return if !data || (name == "FunT" && data.empty?)
        width = name == "FunT" ? 6 : 3
        count = data.unpack1("N")
        raise Error, "Truncated BEAM #{name} table." unless count && count * width * 4 + 4 <= data.bytesize
        raise Error, "Exceeded max_table_rows." if (@rows -= count).negative?
        tail(name, data.bytesize - count * width * 4 - 4)
        Array.new(count) do |i|
          a, b, c, index, free, old = data.unpack("N#{width}", offset: 4 + i * width * 4)
          if name == "ImpT"
            { "module_index" => a, "module" => atom(a), "function_index" => b, "function" => atom(b), "arity" => c }
          else
            row = { "function_index" => a, "function" => atom(a), "arity" => b, "label" => c }
            row.merge!("index" => index, "free_vars" => free, "old_unique" => old) if name == "FunT"
            row
          end
        end
      end

      def code
        data = @payloads["Code"]
        return unless data
        size, set, maximum, labels, functions = data.unpack("N5")
        raise Error, "Invalid BEAM Code header." unless size&.between?(16, data.bytesize - 4)
        { "instruction_set" => set, "opcode_max" => maximum, "labels" => labels, "functions" => functions,
          "extra_header_bytes" => size - 16, "instructions" => { "offset" => @code_offset + 4 + size, "bytes" => data.bytesize - size - 4 } }
      end
    end
  end
end
