module Rea
  module Packages
    class Model < Reader
      NAME = "REA model header reader"
      LIMITATIONS = [
        "Facts are file declarations; model behavior, weight values and compatibility with an inference runtime were not verified.",
        "Header SHA-256 commits only to the recorded prefix; file size is a separate observation. Different weights may share these declarations."
      ].freeze
      HEADER_ONLY = "Full-file identity is unknown in header-only mode; normalized_result.artifact records a scoped header SHA-256 and exact source path/extent."
      REPORT_BYTES = 32 << 20
      BITS = {
        4 => %w[F4], 6 => %w[F6_E2M3 F6_E3M2],
        8 => %w[BOOL I8 U8 F8_E5M2 F8_E4M3 F8_E8M0 F8_E4M3FNUZ F8_E5M2FNUZ],
        16 => %w[I16 U16 F16 BF16], 32 => %w[I32 U32 F32], 64 => %w[I64 U64 F64 C64]
      }.flat_map { |bits, names| names.product([bits]) }.to_h.freeze

      def call
        @args["hash"] = @args.fetch("hash", "header")
        raise Error, "Choose header or full hashing." unless %w[header full].include?(@args["hash"])
        %w[max_pickle_opcodes max_pickle_memo_entries].each { |key| limit(key, 1, 16_000_000) if @args.key?(key) }
        full = @args["hash"] == "full"
        @limitations << (full ? "Full-file SHA-256 required streaming the entire file, including tensor data, without interpreting it." :
          "Full-file SHA-256 is unknown because tensor data was not read.")
        result = File.open(@path, File::RDONLY | File::NONBLOCK | File::NOFOLLOW) { |io| read(io.binmode, full) }
        raise Error, "Model report exceeds 32 MiB." if JSON.generate(result).bytesize > REPORT_BYTES
        if full
          subject = Evidence.subject(@path, @artifact["sha256"], "file")
        else
          subject = { "identity" => { "kind" => "unknown", "reason" => "not-observed" }, "name" => nil, "local_path" => nil }
          @limitations = [HEADER_ONLY, *@limitations]
        end
        evidence(subject, result, authority: full ? "shipped-artifact" : "analyst-inference", provider_id: "model-artifact")
      end

      private

      def read(io, full)
        initial = io.stat
        raise Error, "Expected a regular file." unless initial.file?
        raise Error, "Model size exceeds exact host precision." if initial.size >= 2**53
        prefix = io.read(8)
        length = prefix&.unpack1("Q<")
        unless length&.between?(2, initial.size - 8) && length <= REPORT_BYTES / 2
          raise Error, "Native model inspection requires a safetensors file with a valid header up to 16 MiB."
        end
        header = io.read(length)&.force_encoding("UTF-8")
        unless header&.bytesize == length && header.valid_encoding? && header.start_with?("{")
          raise Error, "Expected a UTF-8 safetensors header."
        end
        data = JSON.parse(header, max_nesting: 32, allow_duplicate_key: false)
        @offset = length + 8
        @source = { "source_offset" => 8, "source_length" => length }
        result = inventory(data, initial.size - @offset)
        digest = Digest::SHA256.new.update(prefix).update(header)
        @artifact = { "path" => @path, "file_size" => initial.size, "header_sha256" => digest.hexdigest,
          "header_length" => @offset, "sha256" => nil, "bytes_read" => full ? initial.size : @offset,
          "read_scope" => full ? "full-file" : "header" }
        if full
          remaining = initial.size - @offset
          while remaining.positive?
            chunk = io.read([remaining, 128 << 10].min)
            raise Error, "Truncated model file." unless chunk
            digest.update(chunk)
            remaining -= chunk.bytesize
          end
          @artifact["sha256"] = digest.hexdigest
        end
        [io.stat, File.lstat(@path)].each do |current|
          unless %i[dev ino size mtime ctime].all? { |field| initial.public_send(field) == current.public_send(field) }
            raise Error, "Model file changed while reading."
          end
        end
        result.merge("artifact" => @artifact, "limitations" => @limitations)
      rescue JSON::ParserError
        raise Error, "Invalid or duplicate safetensors JSON declarations."
      end

      def inventory(data, byte_count)
        metadata = data.delete("__metadata__")
        metadata = {} if metadata.nil?
        unless metadata.is_a?(Hash) && metadata.values.all?(String)
          raise Error, "Expected safetensors string metadata."
        end
        if data.size * 512 + metadata.size * 64 + @source["source_length"] * 2 > REPORT_BYTES
          raise Error, "Model declarations exceed the representation allowance."
        end
        entries = metadata.each_with_index.map do |(key, value), index|
          @source.merge("index" => index, "key" => key, "type" => "STRING", "value" => value,
            "element_type" => nil, "element_count" => nil, "preview_complete" => true, "json_pointer" => "/__metadata__/#{escape(key)}")
        end
        names = data.keys.sort_by { |name| name.encode("UTF-16BE") }
        tensors = names.each_with_index.map { |name, index| tensor(name, index, data[name], byte_count) }
        cursor = 0
        tensors.sort_by { |row| row.values_at("data_offset", "byte_length") }.each do |row|
          raise Error, "Gap or overlap in safetensors data." unless row["data_offset"] == cursor
          cursor += row["byte_length"]
        end
        raise Error, "Unindexed safetensors data." unless cursor == byte_count
        groups = tensors.group_by { |row| row["type"] }
        unknown = groups.keys - BITS.keys
        @limitations << "Unknown tensor types prevent storage-size validation: #{unknown.join(", ")}" if unknown.any?
        types = groups.map do |type, rows|
          { "type" => type, "tensors" => rows.size, "parameter_count" => rows.sum { |row| row["parameter_count"].to_i }.to_s,
            "bytes" => rows.sum { |row| row["byte_length"] } }
        end
        { "format" => "safetensors", "version" => nil, "byte_order" => "little", "alignment" => nil,
          "tensor_data_offset" => @offset, "metadata" => entries, "tensors" => tensors,
          "totals" => { "confidence" => "derived", "parameter_count" => types.sum { |row| row["parameter_count"].to_i }.to_s,
            "tensor_bytes" => byte_count, "by_type" => types },
          "coverage" => { "header" => "complete", "tensor_data" => "not-interpreted", "array_values" => "complete",
            "tensor_ranges" => "complete", "storage_sizes" => unknown.empty? ? "complete" : "partial" } }
      end

      def tensor(name, index, entry, byte_count)
        raise Error, "Invalid safetensors tensor." unless entry.is_a?(Hash)
        type, shape, offsets = entry.values_at("dtype", "shape", "data_offsets")
        unless string(type) && shape.is_a?(Array) && offsets.is_a?(Array) && offsets.length == 2 &&
            offsets.all? { |n| n.is_a?(Integer) && n.between?(0, byte_count) } && offsets[0] <= offsets[1]
          raise Error, "Invalid safetensors type, shape or offsets."
        end
        count = shape.reduce(1) do |product, n|
          unless n.is_a?(Integer) && n.between?(0, 2**64 - 1) && n * product < 2**64
            raise Error, "Invalid safetensors dimensions or parameter count."
          end
          n * product
        end
        length = offsets[1] - offsets[0]
        bits = BITS[type]
        raise Error, "Safetensors storage size does not match dtype and shape." if bits && count * bits != length * 8
        @source.merge("index" => index, "name" => name, "type" => type, "type_id" => nil, "shape" => shape.map(&:to_s),
          "data_offset" => offsets[0], "file_offset" => @offset + offsets[0], "byte_length" => length,
          "parameter_count" => count.to_s, "byte_length_state" => "declared", "storage_validation" => bits ? "consistent" : "unknown",
          "json_pointer" => "/#{escape(name)}")
      end
    end
  end
end
