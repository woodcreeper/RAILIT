module Rea
  module Apple
    class Ips
      PROVIDER = { "id" => "rea-apple-ips", "name" => "REA Apple IPS parser", "version" => "1" }.freeze
      LIMITATIONS = [
        "Rows reproduce the selected .ips JSON; they do not establish that the process still exists or that a live kernel agrees with the recorded state.",
        "Frames join a caller-selected Mach-O or dSYM only by matching slice LC_UUID and architecture; function and symbol resolution at a joined static address stays unobserved.",
        "Symbol names printed inside the report are recorded claims and are not verified."
      ].freeze
      LIMITS = { "max_file_bytes" => [1 << 20, 16 << 20, 2], "max_threads" => [256, 4096], "max_frames" => [8192, 65_536],
        "max_images" => [1024, 4096], "max_registers" => [16_384, 262_144], "max_integer_text_bytes" => [8 << 20, 64 << 20],
        "max_join_bytes" => [64 << 20, 256 << 20, 2] }.freeze
      SOURCES = { "P" => "process", "S" => "shared cache", "C" => "shared cache library", "K" => "kernel",
                  "U" => "kernel cache", "T" => "kernel text exec", "A" => "absolute" }.freeze
      TYPES = { Hash => "object", Array => "array", String => "string", Integer => "integer", Float => "number",
                TrueClass => "boolean", FalseClass => "boolean", NilClass => "null" }.freeze

      def initialize(args)
        raise Error, "Executable joins are unavailable." if args.key?("join_path")
        @limits = LIMITS.to_h { |key, range| [key, Apple.limit(args, key, *range)] }
        @remaining = @limits["max_integer_text_bytes"]
        @mismatches = []
        @frames = @slots = 0
      end

      def inspect_file(input)
        path = Rea.path(input)
        bytes = Rea.read(path, limit: @limits["max_file_bytes"])
        artifact = { "path" => path, "sha256" => Digest::SHA256.hexdigest(bytes), "bytes" => bytes.size }
        bytes.force_encoding("UTF-8")
        raise Error, "Expected UTF-8 IPS JSON." unless bytes.valid_encoding? && !bytes.include?("\0")
        header, body = bytes.delete_prefix("\uFEFF").split(/\r\n|\r|\n/, 2).map do |part|
          JSON.parse(part, max_nesting: 64, allow_duplicate_key: false)
        end
        unless header.is_a?(Hash) && header["bug_type"] == "309" && body.is_a?(Hash)
          raise Error, "Expected an Apple crash report with bug_type 309 and a JSON body."
        end
        result = parse(header, body).merge("artifact" => artifact, "limitations" => LIMITATIONS)
        Evidence.create(Evidence.subject(path, artifact["sha256"], "file"), "inspect_apple_ips", result,
          provider: PROVIDER, confidence: "observed", parameters: @limits.merge("path" => path),
          limitations: LIMITATIONS, caller_input_path: input, locations: [{ "kind" => "artifact-path", "path" => path }])
      rescue JSON::ParserError
        raise Error, "Invalid crash report JSON."
      end

      private

      def parse(header, body)
        metadata = fields(header, "metadata", %w[bug_type timestamp os_version bundleID incident_id name build_version], %w[platform])
        image_rows = rows(body, "usedImages", "images")
        @images = image_rows.map.with_index { |row, i| image(row, i) }
        thread_rows = rows(body, "threads", "threads")
        faulting, @fault = index(body["faultingThread"], thread_rows, "body.faultingThread")
        threads = thread_rows.map.with_index { |row, i| thread(row, i, image_rows) }
        exc = typed(body["exception"], "body.exception", "object")
        exception = fields(exc, "body.exception", %w[type signal subtype codes message]) if exc
        termination = termination_fields(typed(body["termination"], "body.termination", "object"))
        process = fields(body, "body", %w[procName procPath parentProc cpuType], %w[pid parentPid],
          %w[osVersion translated faultingThread threads exception termination usedImages])
        process["translated"] = typed(body["translated"], "body.translated", "boolean")
        process["os_version"] = os_version(body["osVersion"])
        reason = "#{@mismatches.size} recorded value(s) did not satisfy the documented type, format or reference and were not interpreted; see type_mismatches" if @mismatches.any?
        { "metadata" => metadata, "process" => process, "exception" => exception, "termination" => termination,
          "faulting_thread" => faulting, "threads" => threads, "images" => @images, "join" => nil,
          "classification" => classify(exception, termination), "unlisted_body_keys" => process.delete("unlisted_keys"),
          "coverage" => { "status" => reason ? "partial" : "complete", "reason" => reason, "type_mismatches" => @mismatches,
            "threads" => threads.size, "frames" => @frames, "images" => @images.size,
            "registers" => threads.sum { |t| t["registers"].size } } }
      end

      def typed(value, path, expected, required = false)
        return value if TYPES[value.class] == expected || (!required && value.nil?)
        @mismatches << { "path" => path, "expected" => expected, "observed" => TYPES.fetch(value.class, "absent") }
        nil
      end

      def rows(body, key, label)
        values = typed(body.fetch(key, :absent), "body.#{key}", "array", true) || []
        raise Error, "Too many #{label}." if values.size > @limits["max_#{label}"]
        values
      end

      def recorded(n)
        return unless n
        decimal = n.to_s
        hex = "0x#{n.to_s(16)}" if n >= 0
        @remaining -= 2 * (decimal.size + hex.to_s.size)
        raise Error, "Crash report integer text exceeds its budget." if @remaining.negative?
        { "decimal" => decimal, "hex" => hex }
      end

      ALIASES = { "bundleID" => "bundle_id", "procName" => "name", "procPath" => "path", "parentProc" => "parent",
                  "parentPid" => "parent_pid", "cpuType" => "cpu_type", "byPid" => "by_pid", "byProc" => "by_proc",
                  "releaseType" => "release_type", "symbolLocation" => "symbol_location", "symbol" => "recorded_symbol" }.freeze

      def fields(data, path, strings, integers = [], extra = [])
        unlisted = data.keys - strings - integers - extra
        raise Error, "Too many unlisted fields." if unlisted.size > 1024
        out = { "unlisted_keys" => unlisted }
        strings.each { |key| out[ALIASES.fetch(key, key)] = typed(data[key], "#{path}.#{key}", "string") }
        integers.each { |key| out[ALIASES.fetch(key, key)] = recorded(typed(data[key], "#{path}.#{key}", "integer")) }
        out
      end

      def index(value, rows, path)
        return if value.nil?
        error = { "path" => path, "expected" => "unsigned 32-bit integer" }
        unless value.is_a?(Integer) && value.between?(0, 0xffffffff)
          error["observed"] = TYPES[value.class]
          error.merge!("observed" => "integer out of range", "recorded_integer" => value.to_s) if value.is_a?(Integer)
          @mismatches << error
          return
        end
        return [value, value] if rows[value].is_a?(Hash)
        @mismatches << error.merge("expected" => "index of a recorded object row", "recorded_integer" => value.to_s,
          "observed" => value < rows.size ? "integer references a non-object row" : "integer reference out of range")
        [value, nil]
      end

      def image(row, i)
        path = "body.usedImages[#{i}]"
        row = typed(row, path, "object", true) || {}
        result = fields(row, path, %w[source arch name path], %w[base size], %w[uuid])
        raw = typed(row["uuid"], "#{path}.uuid", "string")
        if raw && /\A(?:\h{32}|\h{8}-\h{4}-\h{4}-\h{4}-\h{12})\z/.match?(raw)
          hex = raw.delete("-").upcase
          uuid = [hex[0, 8], hex[8, 4], hex[12, 4], hex[16, 4], hex[20, 12]].join("-") unless hex == "0" * 32
        elsif raw
          @mismatches << { "path" => "#{path}.uuid", "expected" => "32 hexadecimal UUID digits with optional canonical hyphens",
            "observed" => "malformed UUID string", "recorded_value" => raw }
        end
        result.merge("source_meaning" => SOURCES[result["source"]], "index" => i, "uuid" => uuid,
          "uuid_unknown" => !uuid || result["arch"].to_s.empty?)
      end

      def thread(row, i, images)
        path = "body.threads[#{i}]"
        row = typed(row, path, "object", true) || {}
        rows = typed(row["frames"], "#{path}.frames", "array") || []
        @frames += rows.size
        raise Error, "Too many crash frames." if @frames > @limits["max_frames"]
        frames = rows.map.with_index do |item, n|
          key = "#{path}.frames[#{n}]"
          item = typed(item, key, "object", true) || {}
          id, resolved = index(item["imageIndex"], images, "#{key}.imageIndex")
          offset = typed(item["imageOffset"], "#{key}.imageOffset", "integer")
          base = images[resolved]["base"] if resolved
          address = base + offset if base.is_a?(Integer) && offset
          role = if n > 0 then "return_address"
          elsif !@fault then "unknown"
          elsif i == @fault then "faulting_instruction"
          else "current_instruction"
          end
          fields(item, key, %w[symbol], %w[symbolLocation], %w[imageIndex imageOffset inline]).merge(
            "thread_index" => i, "frame_index" => n, "image_index" => id, "image_offset" => recorded(offset),
            "runtime_address" => recorded(address), "role" => role, "inline" => typed(item["inline"], "#{key}.inline", "boolean"))
        end
        result = fields(row, path, %w[name queue], %w[id], %w[triggered frames threadState])
        state = typed(row["threadState"], "#{path}.threadState", "object") || {}
        result.merge("index" => i, "frames" => frames, "triggered" => typed(row["triggered"], "#{path}.triggered", "boolean"),
          "state_flavor" => typed(state["flavor"], "#{path}.threadState.flavor", "string"),
          "registers" => registers(state, "#{path}.threadState"))
      end

      def registers(state, path)
        values = []
        add = lambda do |name, item, key|
          @slots += 1
          raise Error, "Too many recorded registers." if @slots > @limits["max_registers"]
          if item.is_a?(Hash)
            number = typed(item.fetch("value", :absent), "#{key}.value", "integer")
            description = typed(item["description"], "#{key}.description", "string")
          elsif item.is_a?(Integer)
            number = item
          elsif item
            typed(item, key, "integer or object with integer value")
          end
          values << { "name" => name, "value" => recorded(number), "description" => description } if number
        end
        typed(state["x"], "#{path}.x", "array")&.each_with_index { |item, i| add.call("x#{i}", item, "#{path}.x[#{i}]") }
        state.except("x", "flavor").each do |key, value|
          if key == "rosetta"
            typed(value, "#{path}.rosetta", "object")&.each { |k, v| add.call("rosetta.#{k}", v, "#{path}.rosetta.#{k}") }
          else
            add.call(key, value, "#{path}.#{key}")
          end
        end
        values
      end

      def os_version(value)
        return if value.nil?
        return { "form" => "text", "text" => value } if value.is_a?(String)
        return typed(value, "body.osVersion", "string or object") unless value.is_a?(Hash)
        fields(value, "body.osVersion", %w[train build releaseType], [], ["isEmbedded"]).merge(
          "form" => "structured", "is_embedded" => typed(value["isEmbedded"], "body.osVersion.isEmbedded", "boolean"))
      end

      def termination_fields(data)
        return unless data
        reasons = typed(data["reasons"], "body.termination.reasons", "array")
        raise Error, "Too many termination reasons." if reasons && reasons.size > 256
        result = fields(data, "body.termination", %w[namespace indicator byProc], %w[code flags byPid], ["reasons"])
        result["reasons"] = reasons&.each_with_index&.filter_map { |reason, i| typed(reason, "body.termination.reasons[#{i}]", "string") }
        result
      end

      def classify(exception, termination)
        matches = []
        add = lambda do |rule, values|
          fields = values.filter_map { |name, value| { "name" => name, "value" => value } unless value.to_s.empty? }
          matches << { "rule" => rule, "fields" => fields }
        end
        code = termination&.fetch("code")
        rule = { "0x8badf00d" => "watchdog", "0xdead10cc" => "dead10cc", "0xc00010ff" => "thermal" }[code&.fetch("hex")]
        add.call(rule, "termination.code" => code["decimal"], "termination.code_hex" => code["hex"]) if rule
        if exception && (subtype = exception["subtype"])
          values = { "exception.type" => exception["type"], "exception.subtype" => subtype }
          if exception["type"] == "EXC_GUARD"
            add.call("guarded_file_descriptor", values) if subtype.include?("GUARD_TYPE_FD")
            add.call("guarded_mach_port", values) if subtype.include?("GUARD_TYPE_MACH_PORT")
          end
          add.call("possible_pointer_authentication_failure", values) if subtype.end_with?("(possible pointer authentication failure)")
        end
        if termination && termination["namespace"] == "DYLD"
          missing = termination["reasons"]&.find { |reason| reason.include?("Library not loaded") }
          if missing || termination["indicator"] == "Library missing"
            add.call("dyld_missing_library", "termination.namespace" => "DYLD", "termination.indicator" => termination["indicator"],
              "termination.reasons" => missing)
          end
        end
        { "status" => matches.empty? ? "unclassified" : "classified", "matches" => matches }
      end
    end
  end
end
