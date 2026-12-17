# frozen_string_literal: true

module Rea
  module Captures
    class Har
      PROVIDER = { "id" => "railit-har", "name" => "RAILIT offline HAR metadata", "version" => "1" }.freeze
      METHODS = %w[GET HEAD POST PUT DELETE PATCH OPTIONS CONNECT TRACE].freeze
      LIMITATIONS = [
        "Historical HAR metadata only. No recorded URL was contacted and runtime attribution is unknown.",
        "URLs, request and response bodies, headers, cookies, query data and free text are omitted.",
        "Timings and sizes are producer declarations. No payloads or protobuf messages are decoded."
      ].freeze

      def initialize(args)
        @args = args
      end

      def inspect_file
        raise Error, "Only HAR 1.2 input is supported." unless @args["format"] == "har"
        raise Error, "Protobuf decoding is unavailable." if @args.key?("protobuf")
        raise Error, "Custom capture deadlines are unavailable." if @args.key?("capture_timeout_ms")
        path = Rea.path(@args["capture_path"])
        bytes = Rea.read(path, limit: budget("max_input_bytes", 32 << 20))
        sha = Digest::SHA256.hexdigest(bytes)
        secrets = @args.fetch("sensitive_values", [])
        unless secrets.is_a?(Array) && secrets.all? { |s| s.is_a?(String) && !s.empty? && !path.include?(s) && !sha.include?(s) }
          raise Error, "Invalid sensitive values or protected artifact identity."
        end
        document = JSON.parse(bytes, max_nesting: budget("max_nesting_depth", 64))
        log = document["log"] if document.is_a?(Hash)
        unless log.is_a?(Hash) && log["version"] == "1.2" && log["entries"].is_a?(Array)
          raise Error, "Expected a HAR 1.2 log with entries."
        end
        entries = log["entries"]
        raise Error, "Too many HAR entries." if entries.size > 50_000
        ordinals = @args.fetch("record_ordinals") { (0...entries.size).to_a }
        unless ordinals.is_a?(Array) && ordinals.size <= entries.size && ordinals.uniq.size == ordinals.size &&
            ordinals.all? { |i| i.is_a?(Integer) && i.between?(0, entries.size - 1) } && (!@args.key?("record_ordinals") || ordinals.any?)
          raise Error, "Choose existing, unique HAR entry ordinals."
        end
        records = entries.map.with_index { |entry, i| project(entry, i) }
        result = { "decoder" => PROVIDER, "container" => { "reported" => { "log" => { "version" => "1.2", "entries" => nil } },
          "records_pointer" => "/log/entries", "numeric_literals" => [], "redactions" => [] },
          "total_records" => records.size, "records" => ordinals.map { |i| records[i] },
          "artifact" => { "path" => path, "sha256" => sha, "bytes" => bytes.size },
          "runtime_attribution" => "unknown", "limitations" => LIMITATIONS }
        output = JSON.generate(result)
        raise Error, "Projected capture exceeds max_reply_bytes." if output.bytesize > budget("max_reply_bytes", 32 << 20)
        raise Error, "Protected literal occurs in projected metadata." if secrets.any? { |s| output.include?(s) }
        params = { "capture_path" => path, "format" => "har", "record_ordinals" => ordinals, "sensitive_value_count" => secrets.size }
        Evidence.create(Evidence.subject(path, sha, "file"), "inspect_web_network_capture", result,
          parameters: params, provider: PROVIDER, authority: "historical-reference", confidence: "observed",
          limitations: LIMITATIONS, locations: [{ "kind" => "artifact-path", "path" => path }])
      rescue JSON::JSONError, EncodingError
        raise Error, "Malformed HAR file or nesting limit exceeded."
      end

      private

      def budget(key, maximum)
        [Captures.integer(@args.fetch(key, maximum), 1...2**53), maximum].min
      end

      def project(entry, index)
        request, response = entry.values_at("request", "response") if entry.is_a?(Hash)
        unless request.is_a?(Hash) && request["method"].is_a?(String) && request["url"].is_a?(String) &&
            response.is_a?(Hash) && response["status"].is_a?(Integer) && response["status"].between?(0, 999)
          raise Error, "Malformed HAR entry at ordinal #{index}."
        end
        method = METHODS.include?(request["method"]) ? request["method"] : "OTHER"
        facts = { "request" => { "method" => method }, "response" => { "status" => response["status"] } }
        { "request" => request, "response" => response }.each do |side, source|
          %w[headersSize bodySize].each do |key|
            facts[side][key] = source[key] if source[key].is_a?(Integer) && source[key].between?(-1, 2**53 - 1)
          end
        end
        facts["time"] = entry["time"] if entry["time"].is_a?(Numeric) && entry["time"].between?(0, 2**53 - 1)
        if entry["timings"].is_a?(Hash)
          facts["timings"] = entry["timings"].slice(*%w[blocked dns connect send wait receive ssl]).select do |_, n|
            n.is_a?(Numeric) && n.between?(-1, 2**53 - 1)
          end
        end
        { "ordinal" => index, "location" => { "kind" => "json-pointer", "pointer" => "/log/entries/#{index}" },
          "reported" => facts, "binary_fields" => [], "numeric_literals" => [], "redactions" => [] }
      end
    end
  end
end
