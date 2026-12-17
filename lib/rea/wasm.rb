# frozen_string_literal: true

require "stringio"

module Rea
  class Wasm
    NAMES = %w[inspect_wasm_artifact compare_wasm_interfaces].freeze
    DESCRIPTIONS = {
      "inspect_wasm_artifact" => "Read Core WebAssembly sections and declared imports and exports from a local file. Structural inspection only, without WABT, instruction validation or execution.",
      "compare_wasm_interfaces" => "Compare declared names, kinds and signatures in two verified WebAssembly inspection records. Duplicate or incomplete declarations remain unknown."
    }.freeze
    PROVIDER = { "id" => "railit-wasm", "name" => "RAILIT core WebAssembly declarations", "version" => "1" }.freeze
    SECTIONS = %w[Custom Type Import Function Table Memory Global Export Start Elem Code Data DataCount Tag].freeze
    ORDER = [1, 2, 3, 4, 5, 13, 6, 7, 8, 9, 12, 10, 11].freeze
    KINDS = %w[func table memory global tag].freeze
    TYPES = { 0x7f => "i32", 0x7e => "i64", 0x7d => "f32", 0x7c => "f64", 0x7b => "v128",
              0x70 => "funcref", 0x6f => "externref" }.freeze

    def self.call(name, args)
      case name
      when "inspect_wasm_artifact" then new(args).inspect_file
      when "compare_wasm_interfaces" then new(args).compare
      else raise Error, "Unsupported WebAssembly operation."
      end
    end

    def initialize(args)
      @args = args
      @budget = limit("max_interface_bytes", 32 << 20)
    end

    def inspect_file
      if @args.key?("max_tool_bytes") || @args.key?("command_timeout_ms")
        raise Error, "Tool and process limits require a WABT-based inspection."
      end
      @remaining = 64 << 20
      @types, @entries, @sections = [], [], []
      @indices = KINDS.to_h { |kind| [kind, []] }
      paths = limit("max_artifact_paths", 16, 128)
      glue, candidates = %w[glue_paths candidate_paths].map do |key|
        values = @args.fetch(key, [])
        raise Error, "Too many auxiliary paths." unless values.is_a?(Array) && values.size <= paths
        values.map { |path| Rea.path(path) }.uniq
      end
      path = Rea.path(@args["path"])
      artifact = read_file(path) { |bytes| parse(bytes) }
      candidates = [artifact] + (candidates - [path]).map { |file| read_file(file) }
      warnings = [
        "Only declared Core WebAssembly interfaces and section boundaries are inspected. Instruction bodies and custom metadata are not validated or disassembled.",
        "No module, imported code or glue was executed. Static associations do not prove runtime linkage."
      ]
      data = { "artifact" => artifact, "validation" => "structural-only", "sections" => @sections,
        "interface" => { "state" => "complete", "entries" => @entries, "issues" => [] },
        "imports" => forms("import"), "exports" => forms("export"),
        "debug_name_metadata" => @named ? "unknown" : "not-present", "candidates" => candidates,
        "glue" => glue.map { |file| glue_facts(file, candidates) }, "runtime_execution" => "not-performed",
        "network_fetch" => "not-performed", "limitations" => warnings }
      raise Error, "WebAssembly report exceeds max_output_bytes." if JSON.generate(data).bytesize > limit("max_output_bytes", 32 << 20)
      Evidence.create(Evidence.subject(path, artifact["sha256"], "file"), "inspect_wasm_artifact", data, provider: PROVIDER,
        parameters: @args.merge("path" => path), confidence: "observed", limitations: warnings,
        locations: [{ "kind" => "artifact-path", "path" => path }])
    end

    def compare
      scope = @args["scope"]
      raise Error, "Choose imports, exports or both." unless %w[imports exports both].include?(scope)
      groups = {}
      data = {}
      states = %w[left right].map do |side|
        row = Evidence.verify!(@args[side])
        payload = row["normalized_result"]
        artifact = payload["artifact"] if payload.is_a?(Hash)
        unless row["operation"] == "inspect_wasm_artifact" && artifact.is_a?(Hash) &&
            row.dig("subject", "identity", "format") == "file" && row.dig("subject", "identity", "sha256") == artifact["sha256"] &&
            row.dig("parameters", "path") == artifact["path"] && row.dig("subject", "local_path") == artifact["path"]
          raise Error, "Expected matching WebAssembly inspection evidence."
        end
        data[side] = { "evidence_id" => row["evidence_id"], "artifact" => artifact }
        interface = payload.fetch("interface", { "state" => "unknown", "entries" => [] })
        unless interface.is_a?(Hash) && %w[complete partial unknown].include?(interface["state"]) && interface["entries"].is_a?(Array)
          raise Error, "Malformed WebAssembly interface."
        end
        interface["entries"].each do |entry|
          raise Error, "Malformed WebAssembly declaration." unless entry.is_a?(Hash)
          direction, mod, name = entry.values_at("direction", "module", "name")
          unless name.is_a?(String) && ((direction == "import" && mod.is_a?(String)) || (direction == "export" && mod.nil?))
            raise Error, "Malformed WebAssembly interface name."
          end
          next unless scope == "both" || scope == "#{direction}s"
          charge(entry)
          key = [direction, mod, name]
          @budget -= 512 unless groups.key?(key)
          raise Error, "Interface comparison exceeds max_interface_bytes." if @budget.negative?
          group = groups[key] ||= { "direction" => direction, "module" => mod, "name" => name, "left" => [], "right" => [] }
          group[side] << entry
        end
        interface["state"]
      end
      summary = %w[added removed changed unchanged unknown].to_h { |state| [state, 0] }
      changes = groups.sort_by { |key, _| key.map { |part| part.to_s.encode("UTF-16BE") } }.map do |_, group|
        state, reason = compare_entries(group["left"], group["right"], states.all?("complete"))
        summary[state] += 1
        group.merge("state" => state, "reason" => reason)
      end
      coverage = if states.include?("unknown") then "unknown"
      elsif states.include?("partial") || summary["unknown"].positive? then "partial"
      else "complete-within-inputs"
      end
      limitations = [
        "Exact declared interface equality is not runtime/ABI compatibility, successful linking or original-source identity.",
        "Duplicate names and unsupported signatures remain unknown. Comparison uses only the supplied interface declarations."
      ]
      data.merge!("scope" => scope, "coverage" => coverage, "changes" => changes, "summary" => summary, "limitations" => limitations)
      links = %w[left right].map { |key| data.dig(key, "evidence_id") }
      params = @args.slice("scope", "max_interface_bytes").merge("left_evidence_id" => links.first, "right_evidence_id" => links.last)
      subject = { "identity" => { "kind" => "unknown", "reason" => "derived-from-linked-evidence" }, "name" => nil, "local_path" => nil }
      Evidence.create(subject, "compare_wasm_interfaces", data, parameters: params, provider: PROVIDER,
        predicate_type: "rea.wasm-interface-comparison", authority: "analyst-inference", limitations: limitations, links: links)
    end

    private

    def compare_entries(left, right, complete)
      if left.size > 1 || right.size > 1
        return ["unknown", "Duplicate interface names are ambiguous; all occurrences retained"]
      end
      return ["unknown", "Incomplete interface inventories cannot establish per-key uniqueness or absence"] unless complete
      if (left + right).any? { |e| e["issue"] || !KINDS.include?(e["kind"]) || !e["signature"].is_a?(Hash) || e["signature"]["kind"] != e["kind"] }
        return ["unknown", "Signature/type semantics were not admitted for every present entry"]
      end
      return "added" if left.empty?
      return "removed" if right.empty?
      left.first["signature"] == right.first["signature"] ? "unchanged" : "changed"
    end

    def limit(key, default, ceiling = default)
      n = @args.fetch(key, default)
      raise Error, "Use a positive integer for #{key}." unless n.is_a?(Integer) && n > 0
      [n, ceiling].min
    end

    def read_file(path)
      bytes = Rea.read(path, limit: [@remaining, limit("max_input_bytes", 8 << 20, 32 << 20)].min)
      @remaining -= bytes.bytesize
      yield bytes if block_given?
      { "path" => path, "sha256" => Digest::SHA256.hexdigest(bytes), "bytes" => bytes.bytesize }
    end

    def glue_facts(path, candidates)
      require "oxc"
      references = []
      status = "failed"
      artifact = read_file(path) do |bytes|
        text = bytes.force_encoding("UTF-8")
        next unless text.valid_encoding? && text.bytesize <= 2 << 20 && Javascript::SOURCE.match?(path)
        tree = Oxc.parse(text, filename: path, comments: false)
        next if tree.errors? || !tree.program
        status = "complete"
        starts = [0]
        bytes.b.each_line { |line| starts << starts.last + line.bytesize }
        stack = [tree.program]
        while (node = stack.pop)
          value = node["value"]
          if node["type"] == "Literal" && value.is_a?(String) && value.end_with?(".wasm") && !value.include?("\0")
            raise Error, "Too many glue references." if references.size >= 4096
            local = File.expand_path(value.start_with?("/") ? value : File.join(File.dirname(path), value))
            hits = candidates.map { |c| c["path"] }.select { |candidate| File.basename(candidate) == File.basename(value) }
            hits = [local] if hits.include?(local)
            line = starts.bsearch_index { |offset| offset > node["start"] }
            references << { "value" => value, "line" => line, "column" => node["start"] - starts[line - 1],
              "candidate_paths" => hits, "evidence_kind" => "static-literal",
              "association" => hits.empty? ? "unresolved" : hits.first == local ? "local-path-candidate" : "basename-candidates" }
          end
          node.each_value do |child|
            stack << child if child.is_a?(Hash)
            stack.concat(child.grep(Hash)) if child.is_a?(Array)
          end
        end
      end
      { "artifact" => artifact, "parse_status" => status, "references" => references.sort_by { |r| r.values_at("line", "column") } }
    end

    def parse(bytes)
      @io = StringIO.new(bytes)
      raise Error, "Expected a core WebAssembly v1 module." unless take(8) == "\0asm\1\0\0\0".b
      rank = -1
      until @io.eof?
        id = byte
        if id != 0
          next_rank = ORDER.index(id)
          raise Error, "Unknown, repeated or out-of-order section." unless next_rank && next_rank > rank
          rank = next_rank
        end
        size = unsigned
        start = @io.pos
        file = @io
        @io = StringIO.new(take(size))
        description = section(id)
        raise Error, "Trailing data in WebAssembly section." unless @io.eof?
        @io = file
        @sections << { "kind" => SECTIONS[id], "start" => start, "end" => start + size, "bytes" => size, "description" => description }
        raise Error, "Too many WebAssembly sections." if @sections.size > 4096
      end
      raise Error, "Function and code counts differ." unless @function_count.to_i == @code_count.to_i
    end

    def section(id)
      if id.zero?
        name = string
        @named = true if name == "name"
        @io.seek(0, IO::SEEK_END)
        return quoted(name)
      end
      n = unsigned
      return "start: #{n}" if id == 8
      return "count: #{n}" if id == 12
      raise Error, "Too many declared entries." if n > 100_000
      case id
      when 1
        n.times do
          raise Error, "Only core function types are supported." unless byte == 0x60
          @types << { "kind" => "func", "params" => vector, "results" => vector }
        end
      when 2
        n.times do
          mod, name, kind = string, string, external_kind
          index = @indices[kind].length
          signature, form = declaration(kind)
          entry("import", mod, name, kind, index, signature, form)
        end
      when 3, 4, 5, 6, 13
        @function_count = n if id == 3
        n.times do
          declaration(id == 13 ? "tag" : KINDS[id - 3])
          initializer if id == 6
        end
      when 7
        n.times do
          name, kind, index = string, external_kind, unsigned
          signature = @indices[kind].fetch(index) { raise Error, "Invalid WebAssembly export index." }
          entry("export", nil, name, kind, index, signature, index.to_s)
        end
      when 10
        @code_count = n
        n.times do
          body = take(unsigned)
          raise Error, "Incomplete WebAssembly function body." unless body.end_with?("\x0b")
        end
      else @io.seek(0, IO::SEEK_END)
      end
      "count: #{n}"
    end

    def declaration(kind)
      index = @indices[kind].length
      case kind
      when "func", "tag"
        raise Error, "Unsupported tag attribute." if kind == "tag" && byte != 0
        type = unsigned
        signature = @types.fetch(type) { raise Error, "Invalid WebAssembly type index." }.merge("kind" => kind)
        form = "(type #{type})"
      when "global"
        value, mutable = value_type, byte
        raise Error, "Invalid global mutability." if mutable > 1
        signature = { "kind" => kind, "value_type" => value, "mutable" => mutable == 1 }
        form = mutable == 1 ? "(mut #{value})" : value
      when "memory", "table"
        element = value_type if kind == "table"
        raise Error, "Invalid table element." if element && !%w[funcref externref].include?(element)
        flags = unsigned
        raise Error, "Unsupported memory limits." if flags > 7 || (flags & 3) == 2
        bits = flags[2] == 1 ? 64 : 32
        min = unsigned(bits)
        max = unsigned(bits) if flags.odd?
        raise Error, "Invalid memory limits." if max && max < min
        shared = flags[1] == 1
        signature = { "kind" => kind, "minimum" => min.to_s, "maximum" => max&.to_s, "shared" => shared, "address_type" => "i#{bits}" }
        element ? signature["element"] = element : signature["page_size"] = "65536"
        form = [("i64" if bits == 64), min, max, ("shared" if shared), element].compact.join(" ")
      end
      @indices[kind] << signature
      [signature, "(;#{index};) #{form}"]
    end

    def initializer
      case byte
      when 0x41, 0x42
        10.times { break if byte < 128 }
      when 0x43 then take(4)
      when 0x44 then take(8)
      when 0x23, 0xd0, 0xd2 then unsigned
      else raise Error, "Unsupported WebAssembly global initializer."
      end
      raise Error, "Unsupported extended constant expression." unless byte == 0x0b
    end

    def entry(direction, mod, name, kind, index, signature, form)
      names = [mod, name].compact.map { |s| quoted(s) }.join(" ")
      row = { "direction" => direction, "module" => mod, "name" => name, "kind" => kind, "index" => index,
        "signature" => signature, "wat_form" => "(#{direction} #{names} (#{kind} #{form}))", "issue" => nil }
      charge(row)
      @entries << row
    end

    def charge(row)
      # REA accounts for six bytes per UTF-16 code unit in its representation limit.
      fields = row.values_at("module", "name", "wat_form", "issue").compact
      signature = row["signature"]
      @budget -= 1024
      if signature.is_a?(Hash)
        if %w[func tag].include?(signature["kind"])
          vectors = signature.values_at("params", "results")
          raise Error, "Invalid WebAssembly type vectors." unless vectors.all?(Array)
          @budget -= vectors.sum(&:length) * 16
        else
          fields.concat(signature.values.grep(String))
        end
      end
      raise Error, "Invalid WebAssembly declaration text." unless fields.all?(String)
      @budget -= fields.sum { |s| s.ascii_only? ? s.size : s.encode("UTF-16LE").bytesize / 2 } * 6
      raise Error, "WebAssembly interface exceeds max_interface_bytes." if @budget.negative?
    end

    def forms(direction)
      @entries.filter_map { |entry| entry["wat_form"] if entry["direction"] == direction }
    end

    def quoted(name)
      '"' + name.b.gsub(/[^ !#-\[\]-~]/n) { |char| "\\%02x" % char.ord } + '"'
    end

    def vector
      n = unsigned
      raise Error, "Too many WebAssembly value types." if n > 65_536
      Array.new(n) { value_type }
    end

    def external_kind
      KINDS.fetch(byte) { raise Error, "Unknown WebAssembly interface kind." }
    end

    def value_type
      TYPES.fetch(byte) { raise Error, "Unsupported WebAssembly value type." }
    end

    def string
      name = take(unsigned).force_encoding("UTF-8")
      raise Error, "Invalid WebAssembly name." unless name.valid_encoding? && name.bytesize <= 65_536
      name
    end

    def unsigned(bits = 32) = Wasm.unsigned(@io, bits)

    def self.unsigned(io, bits = 32)
      value = 0
      0.step(bits - 1, 7) do |shift|
        b = io.getbyte || raise(Error, "Truncated WebAssembly integer.")
        value |= (b & 127) << shift
        return value if b < 128 && value < (1 << bits)
      end
      raise Error, "Invalid WebAssembly LEB128 integer."
    end

    def byte
      @io.getbyte || raise(Error, "Truncated WebAssembly module.")
    end

    def take(n)
      raise Error, "Truncated WebAssembly section." if n > @io.size - @io.pos
      @io.read(n)
    end
  end
end
