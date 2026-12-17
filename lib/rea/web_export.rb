# frozen_string_literal: true

module Rea
  # All bytes come from the supplied capture. URLs only suggest relative names.
  class WebExport
    NAMES = %w[export_web_scripts].freeze
    PROVIDER = { "id" => "rea-web-script-export", "name" => "REA captured script export", "version" => "1" }.freeze
    MAX_INPUT = 64 << 20
    MAX_SCRIPTS = 4096
    PROVENANCE = "Captured response-body bytes are the result of Playwright's Response.body() API. Playwright may satisfy that API with a credentialed follow-up load of the request URL when CDP has no body, so transaction and event links do not verify that retained bytes came from the original network transaction."
    LIMITATIONS = [
      "Only script bytes retained in this capture are exported. Sources are not refetched or executed, and a response or Debugger source does not prove execution.",
      "Ordinary unambiguous URL paths preserve relative module layouts by origin, including case-distinct spellings. Query variants, exact path collisions, file/directory prefixes, inline sources, and unrepresentable paths are isolated. A case-distinct pair is isolated only when the destination filesystem cannot store both spellings; the record names that pair. Browser module relationships of isolated paths remain unknown.",
      "Local JavaScript analysis does not implement browser import maps, root-relative URL resolution, remote URL loading, or browser runtime behavior. It may strip import queries and fragments; isolated variants are not canonical targets.",
      "Source-map declarations are retained as metadata. No source maps or missing dependencies are fetched or reconstructed.",
      "Scenario response bytes preserve the output of Playwright's Response.body() API; any source-body provenance caveat from the capture is retained in this manifest. Debugger sources are the exposed text encoded as UTF-8. Redacted bytes are exported exactly as retained, and may no longer parse as JavaScript."
    ].freeze
    NO_CONTENT = "No selected, completed script response bytes were retained for this request."
    NO_URL = "Source has no absolute HTTP URL (for example an inline script)."
    BAD_PATH = "URL path is not an ordinary portable JavaScript module path."
    COLLISION = "Captured paths collide by content version or file/directory prefix."
    PAGE_FIELDS = %w[status conditions policy_filtered_sections attach_limited_sections truncated_sections unavailable_sections excluded dropped_events].freeze
    DROP_COUNTS = %w[scripts network_requests console_events websocket_connections websocket_frames webmcp_tools timeline_events total].freeze
    SCENARIO_FIELDS = %w[status equality_eligible missing_sections truncated_sections].freeze

    def self.call(name, args)
      require "uri"
      new(args).publish(name)
    rescue SystemCallError => e
      raise Error, "Web script export failed. #{e.message}"
    rescue KeyError, ArgumentError, TypeError, NoMethodError, JSON::JSONError, EncodingError
      raise Error, "Malformed script capture or export request."
    end

    def initialize(args)
      raise Error, "Supply capture_path or capture." if args.key?("capture_path") == args.key?("capture")
      output = args.fetch("output_directory")
      @output = Rea.path(output)
      if output.split("/").include?("..") || @output == "/" || %w[. ..].include?(File.basename(output))
        raise Error, "Choose a new output directory without traversal."
      end
      parent = File.dirname(@output)
      real = File.realpath(parent)
      system_alias = RUBY_PLATFORM.include?("darwin") && parent.match?(%r{\A/(var|tmp|etc)(?:/|\z)}) && real == "/private#{parent}"
      raise Error, "Choose a real parent directory." unless File.directory?(real) && (real == parent || system_alias)
      @root = File.join(real, File.basename(@output))
      raise Error, "Output directory already exists." if File.exist?(@root) || File.symlink?(@root)
      @created, @spellings = {}, {}
      @remaining = MAX_INPUT
      @payloads = {}
      read_capture(args)
    end

    def publish(name)
      mkdir(@root)
      mkdir(File.join(@root, "files")) if @payloads.any?
      plan
      limits = @limitations.dup
      limits << PROVENANCE if @kind == "browser-scenario" && @payloads.any? && !limits.include?(PROVENANCE)
      limits.concat(LIMITATIONS)
      if @payloads.empty?
        limits << "No script bytes were exportable. Include script sources in inspect_web_page or select response_body in capture_browser_scenario, then capture again."
      end
      input = { "input_path" => File.join(@root, "files"), "format" => "directory" } if @payloads.any?
      result = { "capture_path" => @path, "capture_sha256" => @digest, "capture_kind" => @kind, "source_evidence_id" => @source,
        "capture_completeness" => @complete, "output_directory" => @root, "analysis_input" => input,
        "scripts" => @scripts, "limitations" => limits }
      bytes = JSON.pretty_generate(result) + "\n"
      raise Error, "Manifest exceeds 32 MiB." if bytes.bytesize > (32 << 20)
      path = File.join(@root, "manifest.json")
      digest = sha(bytes)
      write_file(path, bytes, digest)
      result["manifest"] = { "path" => path, "sha256" => digest, "bytes" => bytes.bytesize }
      if @path
        subject = Evidence.subject(@path, @digest, "file")
        selector = { "capture_path" => @path }
      else
        subject = { "identity" => { "kind" => "unknown", "reason" => "derived-from-linked-evidence" }, "name" => nil, "local_path" => nil }
        selector = { "capture" => { "kind" => "retained-evidence", "evidence_id" => @source } }
      end
      record = Evidence.create(subject, name, result, provider: PROVIDER, predicate_type: "rea.web-script-export",
        parameters: selector.merge("output_directory" => @output), authority: "historical-reference", limitations: limits,
        locations: [{ "kind" => "artifact-path", "path" => path }], links: [@source].compact)
    ensure
      rollback unless record
    end

    private

    def sha(bytes) = Digest::SHA256.hexdigest(bytes)

    def read_capture(args)
      if args.key?("capture_path")
        @path = Rea.path(args["capture_path"])
        raw = Rea.read(@path, limit: MAX_INPUT).force_encoding("UTF-8")
        raise Error, "Expected a UTF-8 capture." unless raw.valid_encoding?
        @digest = sha(raw)
        data = Rea.json(raw)
      else
        data = args["capture"]
        raise Error, "Capture exceeds 64 MiB." if JSON.generate(data).bytesize > MAX_INPUT
      end
      raise Error, "Expected a saved capture." unless data.is_a?(Hash)
      if !@path || data.key?("normalized_result") || data.key?("evidence_id")
        Evidence.verify!(data)
        @source, operation, data = data.values_at("evidence_id", "operation", "normalized_result")
      end
      raise Error, "Choose a complete page or scenario capture." unless data.is_a?(Hash) && data.key?("scripts") != data.key?("events")
      page = data.key?("scripts")
      if @source && operation != (page ? "inspect_web_page" : "capture_browser_scenario")
        raise Error, "Capture operation does not match its content."
      end
      @kind = page ? "page-inspection" : "browser-scenario"
      @limitations = data.fetch("limitations")
      @complete = completeness(data.fetch("completeness"), page)
      @scripts = page ? page_scripts(data.dig("scripts", "items")) : scenario_scripts(data.dig("events", "items"))
    end

    def completeness(raw, page)
      fields = page ? PAGE_FIELDS : SCENARIO_FIELDS
      complete = raw.slice(*fields)
      lists = page ? PAGE_FIELDS[1..5] : SCENARIO_FIELDS.last(2)
      unless complete.keys == fields && [@limitations, *complete.values_at(*lists)].all? { |a| a.is_a?(Array) && a.size <= 4096 && a.all?(String) } &&
          JSON.generate([@limitations, complete]).bytesize <= (1 << 20)
        raise Error, "Invalid or excessive capture provenance."
      end
      if page
        unless %w[complete_within_window policy_filtered attach_limited truncated].include?(complete["status"]) && complete["excluded"].is_a?(Array)
          raise Error, "Invalid page completeness."
        end
        complete["excluded"] = complete["excluded"].map do |row|
          exclusion = row.slice("section", "reason", "count")
          count = exclusion.fetch("count")
          unless exclusion.values_at("section", "reason").all?(String) && (count.nil? || count.is_a?(Integer) && count >= 0)
            raise Error, "Invalid page exclusion."
          end
          exclusion
        end
        counts = complete["dropped_events"].slice(*DROP_COUNTS)
        raise Error, "Invalid event counts." unless counts.keys == DROP_COUNTS && counts.values.all? { |n| n.is_a?(Integer) && n >= 0 }
        complete["dropped_events"] = counts
      else
        status = complete["missing_sections"].empty? ? "complete" : "incomplete"
        status = "truncated" if complete["truncated_sections"].any?
        unless complete["status"] == status && complete["equality_eligible"] == (status == "complete")
          raise Error, "Invalid scenario completeness."
        end
      end
      complete
    end

    def unavailable(reason, message)
      raise Error, "Invalid omission." unless [reason, message].all? { |v| v.is_a?(String) && !v.empty? }
      { "state" => "unavailable", "reason" => reason, "message" => message }
    end

    def verify(bytes, facts)
      raise Error, "Script exceeds 16 MiB." if bytes.bytesize > (16 << 20)
      raise Error, "Capture exceeds 64 MiB." if (@remaining -= bytes.bytesize).negative?
      unless facts["bytes"].is_a?(Integer) && facts["bytes"] == bytes.bytesize && facts["sha256"] == sha(bytes)
        raise Error, "Captured byte count or SHA-256 mismatch."
      end
      bytes
    end

    def captured(index, bytes, facts, representation, media, redacted)
      raise Error, "Invalid captured media type." unless media.nil? || media.is_a?(String)
      @payloads[index] = bytes
      { "sha256" => facts["sha256"], "bytes" => bytes.bytesize, "media_type" => media, "redacted" => redacted, "representation" => representation }
    end

    def page_scripts(items)
      raise Error, "Expected at most #{MAX_SCRIPTS} page scripts." unless items.is_a?(Array) && items.size <= MAX_SCRIPTS
      items.map.with_index do |script, index|
        source = { "kind" => "page-script", **script.slice("script_key", "frame_id", "is_module", "language", "source_map_url") }
        language = source["language"]
        unless source.size == 6 && source["script_key"].is_a?(String) && source["script_key"].match?(/\Ascr_[a-f0-9]{64}(?:_\d+)?\z/) &&
            [true, false, nil].include?(source["is_module"]) && [language, source["frame_id"], source["source_map_url"]].compact.all?(String)
          raise Error, "Malformed page script metadata."
        end
        entry = script.fetch("source")
        content = case entry.fetch("included")
        when false
          reason = entry.fetch("reason")
          unavailable("source-not-included", reason.empty? ? "Debugger source was not included." : reason)
        when true
          facts = entry.fetch("artifact")
          text = facts.fetch("text")
          raise Error, "Expected UTF-8 script text." unless facts["charset"] == "utf-8" && text.is_a?(String) && text.valid_encoding?
          verify(text, facts)
          if language && language != "JavaScript"
            unavailable("unsupported-language", "Debugger reported language #{language}; JavaScript export was not inferred.")
          else
            captured(index, text, facts, "debugger-source-utf8", facts["media_type"], nil)
          end
        else raise Error, "Invalid script capture state."
        end
        { "source" => source, "url" => script.fetch("url"), "content" => content }
      end
    end

    def scenario_scripts(events)
      raise Error, "Expected at most 50,000 scenario events." unless events.is_a?(Array) && events.size <= 50_000
      requests, counts, responses, bodies, seen = [], Hash.new(0), {}, {}, {}
      events.each do |event|
        seq, id = event.values_at("sequence", "transaction_id")
        raise Error, "Invalid scenario sequence." unless seq.is_a?(Integer) && seq.positive? && !seen[seq]
        seen[seq] = true
        kind = event.fetch("kind")
        if %w[request response network-content].include?(kind) && (!id.is_a?(String) || id.empty?)
          raise Error, "Missing transaction identity."
        end
        case kind
        when "request"
          counts[id] += 1
          requests << event if event["resource_type"] == "script"
        when "response"
          status = event.fetch("status")
          raise Error, "Invalid response status." unless status.is_a?(Integer) && status.between?(100, 999)
          (responses[id] ||= []) << event
        when "network-content"
          body = event.fetch("body")
          raise Error, "Invalid response body state." unless %w[unavailable not_requested not_exposed captured].include?(body["state"])
          if body["state"] == "captured"
            require "base64"
            raise Error, "Expected base64 network content." unless body["encoding"] == "base64"
            bytes = verify(Base64.strict_decode64(body.fetch("content")), body)
          end
          next unless event["phase"] == "response"
          (bodies[event.fetch("source_event_sequence")] ||= []) << [event, bytes]
        end
      end
      raise Error, "Too many script responses." if requests.size > MAX_SCRIPTS
      requests.map.with_index do |request, index|
        id = request.fetch("transaction_id")
        matches = responses.fetch(id, [])
        response = matches.first if matches.one?
        records = response ? bodies.fetch(response["sequence"], []) : []
        ambiguous = counts[id] != 1 || matches.size > 1 || records.size > 1
        response = nil if ambiguous
        source = { "kind" => "scenario-response", "transaction_id" => id, "request_sequence" => request["sequence"],
          "response_sequence" => response&.fetch("sequence"), "status" => response&.fetch("status") }
        content = if ambiguous
          unavailable("ambiguous-transaction", "The capture does not identify one request, response, and content record for this transaction.")
        elsif records.empty?
          unavailable("response-content-not-retained", NO_CONTENT)
        else
          scenario_content(index, id, *records.first)
        end
        { "source" => source, "url" => request.dig("url", "url"), "content" => content }
      end
    end

    def scenario_content(index, id, event, bytes)
      raise Error, "Mismatched response transaction." unless event["transaction_id"] == id
      body = event["body"]
      return unavailable(body["reason"], body["message"]) if body["state"] == "unavailable"
      return unavailable(body["state"], NO_CONTENT) unless body["state"] == "captured"
      format = body["representation"]
      unless %w[playwright-response-body-bytes browser-decoded-response-bytes].include?(format)
        return unavailable("unsupported-body-representation", "Captured representation #{format} is not script response bytes.")
      end
      media = body["media_type"]
      if !body.key?("media_type_source") && event.dig("headers", "state") == "captured"
        types = event.dig("headers", "items").select { |h| h["name"].casecmp?("content-type") }
        values = types.map { |h| h["redacted"] ? nil : h["value"] }.uniq
        media = values.one? ? values.first : nil if types.any?
      end
      raise Error, "Missing response redaction state." unless [true, false].include?(body["redacted"])
      captured(index, bytes, body, format, media, body["redacted"])
    end

    def candidate(url)
      raise Error, "Invalid script URL." unless url.is_a?(String) && url.bytesize <= 16_384
      uri = URI.parse(url)
      return [nil, NO_URL] unless uri.absolute?
      return [nil, "Source URL scheme has no local module layout mapping."] unless uri.is_a?(URI::HTTP)
      return [nil, NO_URL] if uri.host.nil?
      parts = uri.path.delete_prefix("/").split("/", -1)
      unless uri.path.end_with?(".js", ".mjs", ".cjs") && parts.size <= 32 && parts.all? { |part| portable?(part) }
        return [nil, BAD_PATH]
      end
      origin = "#{uri.scheme}://#{uri.host.downcase}"
      origin += ":#{uri.port}" unless uri.port == uri.default_port
      path = "origins/#{sha(origin)}/#{parts.join('/')}"
      reason = "URL query, fragment, or credentials cannot select a canonical local module." if uri.query || uri.fragment || uri.userinfo
      [path, reason]
    rescue URI::Error
      [nil, NO_URL]
    end

    def portable?(part)
      part.bytesize.between?(1, 240) && part.match?(/\A[A-Za-z0-9_~.!$&'()+,;=@-]+\z/) &&
        !part.end_with?(".") && !part.match?(/\A(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|\z)/i)
    end

    def plan
      candidates = @scripts.map { |item| candidate(item["url"]) }
      # Use a separator ordered before every filename character so all children
      # of a path sort together, including file/directory prefix collisions.
      root = first = nil
      candidates.each_index.select { |i| candidates[i][0] }.sort_by { |i| candidates[i][0].tr("/", "\0") }.each do |i|
        path = candidates[i][0]
        if root && (root == path || path.start_with?(root + "/"))
          candidates[first][1] = candidates[i][1] = COLLISION
        else
          root, first = path, i
        end
      end
      @payloads.each do |i, bytes|
        row = @scripts[i]
        path, reason = candidates[i]
        reason ||= destination_collision(path)
        if reason
          path = "isolated/source-#{i + 1}-#{sha(JSON.generate(row['source']))}.js"
        end
        write_file(File.join(@root, "files", path), bytes, row["content"]["sha256"])
        row["content"] = { "state" => "exported", "relative_path" => path, "layout" => reason ? "isolated" : "url-path",
          "layout_reason" => reason, **row["content"] }
      end
    end

    def destination_collision(relative)
      path = File.join(@root, "files")
      relative.split("/").each do |segment|
        path = File.join(path, segment)
        stored = @spellings[path.downcase]
        if stored && stored != path && File.exist?(path) && File.identical?(path, stored)
          requested = path.delete_prefix(@root + "/")
          existing = stored.delete_prefix(@root + "/")
          return "Destination filesystem cannot store both #{requested} and #{existing}; inventory retains both logical names."
        end
      end
      nil
    end

    def mkdir(path)
      raise Error, "Too many output paths." if @created.size >= 16_384
      Dir.mkdir(path, 0o700)
      @created[path] = File.lstat(path)
      @spellings[path.downcase] = path
    end

    def verify_identity(path)
      original = @created.fetch(path)
      current = File.lstat(path)
      unless current.dev == original.dev && current.ino == original.ino && File.realpath(path) == path
        raise Error, "Output path changed during export."
      end
    end

    def write_file(path, bytes, digest)
      parent = @root
      parts = path.delete_prefix(@root + "/").split("/")
      parts.pop
      parts.each do |part|
        verify_identity(parent)
        parent = File.join(parent, part)
        mkdir(parent) unless @created.key?(parent)
      end
      verify_identity(parent)
      File.open(path, File::RDWR | File::CREAT | File::EXCL | File::NOFOLLOW, 0o600) do |io|
        @created[path] = io.stat
        @spellings[path.downcase] = path
        io.binmode.write(bytes)
        io.flush
        io.rewind
        raise Error, "Written script or manifest differs from verified bytes." unless io.size == bytes.bytesize && sha(io.read(bytes.bytesize)) == digest
        verify_identity(path)
      end
    end

    def rollback
      failed = false
      @created.keys.reverse_each do |path|
        verify_identity(path)
        @created.fetch(path).directory? ? Dir.rmdir(path) : File.unlink(path)
      rescue Errno::ENOENT
        next
      rescue Error, SystemCallError
        failed = true
      end
      raise Error, "Export cleanup incomplete under #{@root}." if failed
    end
  end
end
