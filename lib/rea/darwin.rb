require_relative "darwin/image"
require_relative "darwin/mach_o"
require_relative "darwin/function_starts"
require_relative "darwin/reader"
require_relative "darwin/signature"

module Rea
  module Darwin
    NAMES = %w[demangle_swift list_architectures inspect_signature inspect_macho inspect_macho_function_starts].freeze
    PROVIDER = { "id" => "native-macos", "name" => "macOS native inspection utilities", "version" => nil }.freeze

    def self.call(name, args)
      path = Rea.path(args["path"])
      timeout = args.fetch("native_command_timeout_ms", 60_000)
      raise Error, "Choose a positive timeout in milliseconds." unless timeout.is_a?(Integer) && timeout.between?(1, 2**31 - 1)
      bytes = Rea.read(path, limit: Analysis::MAX_FILE_BYTES)
      sha = Digest::SHA256.hexdigest(bytes)
      return FunctionStarts.new(bytes, args).evidence(path, sha) if name == "inspect_macho_function_starts"
      if args["expected_sha256"] && args["expected_sha256"] != sha
        raise Error, "Target changed since open_binary."
      end
      header = Native.header(bytes)
      image = Image.new(bytes) if name != "demangle_swift" || header&.fetch("format", "").to_s.start_with?("mach-o")
      subject = image ? image.subject(path, sha) : Evidence.subject(path, sha, header&.fetch("format") || Analysis.detect(path, bytes), header&.fetch("architecture"))
      locations = []
      provider = Evidence::PROVIDER
      result = case name
      when "inspect_macho"
        parser = MachO.new(image)
        report = parser.read
        locations = parser.locations
        report
      when "list_architectures"
        locations = image.locations
        { "architectures" => image.architectures, "provenance" => [], "limitations" => [] }
      when "demangle_swift", "inspect_signature"
        provider = PROVIDER
        Dir.mktmpdir("railit-reader-") do |dir|
          reader = Reader.new(dir, timeout)
          if name == "demangle_swift"
            demangle(reader, args["symbols"])
          else
            reader.snapshot(bytes)
            Signature.new(reader, image).read
          end
        end
      else raise Error, "Unsupported Apple platform reader."
      end
      params = args.except("path", "expected_sha256", "detail")
      params["input_path"] = args["path"] unless args["expected_sha256"]
      record = Evidence.create(subject, name, result, provider: provider, parameters: params, confidence: "observed",
        limitations: result["limitations"], locations: locations)
      record["caller_input_path"] = args["path"] unless args["expected_sha256"]
      record
    end

    def self.coverage(items, limitation = nil)
      { "items" => items, "total" => limitation ? nil : items.size, "exhaustive" => !limitation, "limitations" => Array(limitation) }
    end

    def self.demangle(reader, symbols)
      unless symbols.is_a?(Array) && symbols.size <= 4096 && symbols.all? { |s| s.is_a?(String) && !s.empty? && !s.match?(/[\r\n\0]/) } &&
          symbols.sum(&:bytesize) <= 128 << 10
        raise Error, "Supply up to 4096 single-line symbols totaling at most 128 KiB."
      end
      output = reader.run("swift-demangle", "--compact", "--", *symbols).first
      lines = output.dup.force_encoding("UTF-8").scrub.lines(chomp: true)
      raise Error, "Unexpected demangler output." unless lines.size == symbols.count { |s| s != "_" }
      rows = symbols.map do |input|
        value = input == "_" ? "" : lines.shift
        linkage = input.sub(/\A__/, "_")
        undecoded = input.match?(/\A[Sse]/) ? "$#{input}" : linkage
        status = if input == "_" then "invalid"
        elsif value != input && value != undecoded then "demangled"
        elsif linkage.match?(/\A(?:_T0|_?\$[Sse]|@__swiftmacro_)/) then "invalid"
        else "unchanged"
        end
        { "input" => input, "output" => value, "status" => status }
      end
      { "symbols" => rows, "provenance" => reader.provenance, "limitations" => [] }
    end
  end
end
