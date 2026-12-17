# frozen_string_literal: true

module Rea
  module V8Cache
    extend self

    NAMES = %w[inspect_v8_code_cache].freeze
    PROVIDER = { "id" => "rea-v8-code-cache", "name" => "REA V8 code cache reader", "version" => "1" }.freeze
    DEFAULTS = { "max_file_bytes" => 32 << 20, "max_strings" => 4096, "min_string_bytes" => 4 }.freeze
    BOUNDS = { "max_file_bytes" => 36..(64 << 20), "max_strings" => 1..65_536, "min_string_bytes" => 4..256 }.freeze
    LEGACY = %w[magic version_hash source_length flag_hash payload_length reserved].freeze
    MODERN = %w[magic version_hash source_length flag_hash build_constant payload_length reserved reserved].freeze

    # These observations are part of the content-addressed REA 7.1.0 report.
    LIMITATIONS = [
      "The payload is serialized V8 heap data, not source. No logic is recovered and no bytecode is decompiled.",
      "Recovering logic requires a version-pinned V8 decompiler (View8-style) that this tool neither installs nor runs.",
      "Embedded strings are byte-pattern observations inside the payload, not parsed heap objects: a reported sequence is not proof V8 retained it as a string, and a missing literal is not proof it is absent.",
      "Header field roles beyond magic, source length, and payload length are inferred from one producer and are version-dependent; treat them as observations, not a fixed ABI.",
      "An unflagged producer word is reported as unknown: whether V8 marks a vm.compileFunction cache at all is a build detail, so the container cannot separate a vm.Script from an unmarked function cache on its own."
    ].freeze
    LEGACY_NOTE = "This container has the six-word header of V8 8.8 through 11.7. That layout is taken from the V8 sources of those releases, not measured against one of their producers, so its source-length role is inferred too."

    def call(name, args)
      raise Error, "Expected a V8 cache inspection." unless NAMES.include?(name) && (args.keys - DEFAULTS.keys - ["path"]).empty?
      path = Rea.path(args["path"])
      params = DEFAULTS.merge(args).merge("path" => path)
      BOUNDS.each do |key, range|
        raise Error, "Choose #{key} in #{range}." unless params[key].is_a?(Integer) && range.cover?(params[key])
      end
      before = Entropy.snapshot(File.stat(path))
      bytes = Rea.read(path, limit: params["max_file_bytes"])
      raise Error, "Cache changed while reading." unless before == Entropy.snapshot(File.stat(path))
      header = parse_header(bytes)
      start = header["header_bytes"]
      payload = bytes.byteslice(start..)
      strings = observations(payload, start, params["min_string_bytes"], params["max_strings"])
      digest = Digest::SHA256.hexdigest(bytes)
      limitations = LIMITATIONS.dup
      limitations << LEGACY_NOTE if start == 24
      report = {
        "artifact" => { "path" => path, "sha256" => digest, "bytes" => bytes.size },
        "header" => header,
        "payload" => { "offset" => start, "bytes" => payload.size, "sha256" => Digest::SHA256.hexdigest(payload), "trailing_bytes" => 0 },
        "embedded_strings" => strings,
        "coverage" => { "status" => "complete", "scanned_bytes" => payload.size, "strings" => strings.size },
        "limitations" => limitations
      }
      Evidence.create(Evidence.subject(path, digest, "file"), name, report, provider: PROVIDER, parameters: params,
        confidence: "observed", caller_input_path: args["path"], limitations: limitations,
        locations: [{ "kind" => "artifact-path", "path" => path }, { "kind" => "file-offset-range", "start" => start, "end" => bytes.size }])
    end

    private

    def parse_header(bytes)
      raise Error, "V8 cache header requires at least 24 bytes." if bytes.size < 24
      words = bytes.unpack("V8")
      raise Error, "Not a V8 code cache." unless words[0] >> 16 == 0xc0de
      # The payload byte count occupies word five or six. Exactly one of
      # those declarations must place the end of the payload at EOF.
      legacy = bytes.size - words[4] == 24
      extent = bytes.size - words[5]
      modern = [28, 32].include?(extent)
      raise Error, "Ambiguous V8 cache layouts." if modern && legacy
      raise Error, "V8 payload length disagrees with file size." unless modern || legacy
      raise Error, "Ambiguous 28-byte V8 cache header." if extent == 28 && words[7] == 0
      extent = 24 if legacy
      roles = legacy ? LEGACY : MODERN
      fields = roles.first(extent / 4).map.with_index do |role, i|
        status = case role
        when "magic", "payload_length" then "confirmed"
        when "source_length" then legacy ? "inferred" : "confirmed"
        when "reserved" then "unconfirmed"
        else "inferred"
        end
        { "offset" => 4 * i, "value" => words[i], "role" => role, "status" => status }
      end
      producer = if words[2].anybits?(0xc0000000) then "module"
      elsif words[2].anybits?(0x20000000) then "compile_function"
      else "unknown"
      end
      { "magic" => words[0], "magic_build_stable" => words[0] >> 16, "fields" => fields,
        "header_bytes" => extent, "source_length" => words[2] & 0x1fffffff, "producer" => producer }
    end

    def observations(payload, base, minimum, maximum)
      rows = []
      cursor = 0
      # Seek the smallest admissible prefix, then skip the full run once,
      # even when it falls just short of a higher caller-selected minimum.
      while (start = payload.index(/[\t\x20-\x7e]{4}/n, cursor))
        cursor = payload.index(/[^\t\x20-\x7e]/n, start + 4) || payload.size
        length = cursor - start
        next if length < minimum
        raise Error, "V8 payload exceeds max_strings." if rows.size >= maximum
        retained = [length, 4096].min
        rows << { "offset" => base + start, "bytes" => length, "retained_bytes" => retained,
          "truncated" => length > retained, "text" => payload.byteslice(start, retained) }
      end
      rows
    end
  end
end
