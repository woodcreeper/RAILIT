# frozen_string_literal: true

module Rea
  module Captures
    class Trace
      LIMITS = { "archive_bytes" => 32 << 20, "decoded_bytes" => 16 << 20, "facts_bytes" => 16 << 20,
        "metadata_bytes" => 4 << 20, "line_bytes" => 1 << 20, "nesting_depth" => 64 }.freeze
      KINDS = { "before" => "action-before", "after" => "action-after", "console" => "console",
        "resource-snapshot" => "network", "screencast-frame" => "screenshot" }.freeze
      PROVIDER = { "id" => "railit-playwright", "name" => "RAILIT offline trace metadata", "version" => "1" }.freeze
      LIMITATIONS = [
        "Recorded producer declarations are not authenticated. The archive was read offline without browser launch, replay or requests to recorded URLs.",
        "Order is preserved within each source member only; no total order or clock alignment is inferred across trace and network streams.",
        "Only v10 stream metadata, action boundaries and event counts are projected. URLs, arguments, console text, selectors, screenshots and resource contents are excluded."
      ].freeze

      def initialize(args)
        raise Error, "Request the trace inventory before selecting an analysis view." if args.key?("view")
        @path = Rea.path(args["path"])
        limits = args.fetch("trace_limits", {})
        raise Error, "Invalid trace limits." unless limits.is_a?(Hash) && (limits.keys - LIMITS.keys).empty?
        @limits = LIMITS.merge(limits) { |_, maximum, value| [maximum, Captures.integer(value, 1...2**53)].min }
        @members, @streams, @events = [], [], []
      end

      def inspect_file
        require "zip"
        bytes = Rea.read(@path, limit: @limits["archive_bytes"])
        @sha = Digest::SHA256.hexdigest(bytes)
        count = Zip::CentralDirectory.new.count_entries(StringIO.new(bytes))
        raise Error, "Too many trace members." if count > 4096
        archive = Zip::File.open_buffer(bytes)
        raise Error, "Duplicate or missing trace members." unless archive.size == count
        archive.each_with_index { |entry, i| inspect_member(entry, i) }
        raise Error, "Expected a Playwright v10 trace." unless @streams.any? { |s| s["role"] == "trace" }
        profile = "playwright-trace-v10"
        counts = @events.map { |e| e["kind"] }.tally
        data = { "kind" => "playwright-trace", "trace_id" => id("playwright_trace", [@sha, 10]), "decoder_profile" => profile,
          "artifact" => { "path" => @path, "sha256" => @sha, "bytes" => bytes.size }, "ordering" => "per-stream-source-order-only",
          "members" => @members, "streams" => @streams, "events" => @events, "diagnostics" => [],
          "summary" => { "events" => @events.size, "action_before" => counts.fetch("action-before", 0),
            "action_after" => counts.fetch("action-after", 0), "console" => counts.fetch("console", 0),
            "network" => counts.fetch("network", 0), "screenshots" => counts.fetch("screenshot", 0), "unavailable_references" => 0 },
          "source_coverage" => { "recording_completeness" => "unknown", "interpretation" => "partial", "resource_contents" => "not-decoded" },
          "limitations" => LIMITATIONS }
        raise Error, "Projected trace exceeds facts_bytes." if JSON.generate(data).bytesize > @limits["facts_bytes"]
        Evidence.create(Evidence.subject(@path, @sha, "file"), "inspect_playwright_trace", data, confidence: "observed",
          parameters: { "path" => @path, "decoder_profile" => profile }, predicate_type: "rea.playwright-trace-inventory",
          provider: PROVIDER, limitations: LIMITATIONS, locations: [{ "kind" => "artifact-path", "path" => @path }])
      rescue Zip::Error, Zlib::Error, ArgumentError, EncodingError, EOFError, RangeError, JSON::JSONError
        raise Error, "Malformed or unsupported Playwright trace."
      end

      private

      def id(prefix, data)
        "#{prefix}_#{Evidence.digest(data)}"
      end

      def inspect_member(entry, i)
        @limits["metadata_bytes"] -= entry.name.bytesize + entry.comment.to_s.bytesize + entry.extra.to_s.bytesize + 46
        raise Error, "Trace metadata exceeds allowance." if @limits["metadata_bytes"].negative?
        raise Error, "Encrypted or linked trace member." if entry.encrypted? || entry.symlink?
        role = entry.name[/\.(trace|network)\z/, 1]
        label = /\A(?:\d+-)?trace\.(trace|network|stacks)\z/.match?(entry.name) ? entry.name : "member-#{i}"
        member_id = id("trace_member", [@sha, "zip-entry:#{i}"])
        @members << { "member_id" => member_id, "path" => label, "logical_path" => label, "kind" => entry.directory? ? "directory" : "file",
          "declared_bytes" => entry.size, "declared_compressed_bytes" => entry.compressed_size,
          "encrypted" => false, "decoded" => !role.nil?, "limitations" => [] }
        return unless role
        @limits["decoded_bytes"] -= entry.size
        raise Error, "Trace streams exceed decoded_bytes." if @limits["decoded_bytes"].negative?
        data = entry.get_input_stream { |io| io.read(entry.size + 1) } || "".b
        raise Error, "Trace stream integrity mismatch." unless data.size == entry.size && Zlib.crc32(data) == entry.crc
        stream = { "stream_id" => id("trace_stream", member_id), "member_id" => member_id, "role" => role,
          "version" => 10, "state" => "supported", "lines" => 0, "supported_events" => 0, "omitted_event_types" => [], "producer" => nil }
        omitted = 0
        data.each_line.with_index(1) do |line, n|
          raise Error, "Trace line exceeds line_bytes." if line.bytesize > @limits["line_bytes"]
          stream["lines"] = n
          raw = JSON.parse(line, max_nesting: @limits["nesting_depth"])
          raise Error, "Expected a trace record." unless raw.is_a?(Hash)
          if n == 1 && role == "trace"
            raise Error, "Expected a Playwright v10 context header." unless raw["type"] == "context-options" && raw["version"] == 10
            name, origin = raw.values_at("browserName", "origin")
            stream["producer"] = { "browser_name" => (name if %w[chromium firefox webkit].include?(name)),
              "origin" => (origin if %w[library testRunner].include?(origin)), "playwright_version" => nil }
          elsif KINDS.key?(raw["type"])
            raise Error, "Trace event budget exceeded." if @events.size >= 20_000
            @events << event(raw, stream, n)
            stream["supported_events"] += 1
          else
            omitted += 1
          end
        end
        raise Error, "Missing trace context." if role == "trace" && !stream["producer"]
        stream["omitted_event_types"] << { "type" => "other", "count" => omitted } if omitted.positive?
        @streams << stream
      end

      def event(raw, stream, line)
        type, call_id, method = raw.values_at("type", "callId", "method")
        member_id = stream["member_id"]
        time = raw[type == "before" ? "startTime" : type == "after" ? "endTime" : "time"]
        snapshot = raw["snapshot"]
        response = snapshot["response"] if snapshot.is_a?(Hash)
        status = response["status"] if response.is_a?(Hash)
        { "event_id" => id("trace_event", [member_id, line]), "stream_id" => stream["stream_id"], "ordinal" => line - 1,
          "source" => { "member_id" => member_id, "line" => line, "record_pointer" => type == "resource-snapshot" ? "/snapshot" : "" },
          "kind" => KINDS.fetch(type), "call_id" => (call_id if call_id.is_a?(String) && /\A(?:call@\d{1,12}|[a-z])\z/.match?(call_id)),
          "page_id" => nil, "time" => (time if time.is_a?(Numeric) && time.finite?),
          "method" => (method if %w[click fill press check uncheck goto navigate selectOption hover waitForSelector close].include?(method)),
          "url" => nil, "status" => (status if status.is_a?(Integer) && status.between?(0, 999)),
          "text" => nil, "selector" => nil, "resource_references" => [], "credential_redacted" => true,
          "reported" => { "type" => type }, "numeric_literals" => [], "redactions" => [] }
      end
    end
  end
end
