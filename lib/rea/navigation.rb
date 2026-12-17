require "stringio"

module Rea
  # One document per MCP connection. Edits are private annotations on an immutable snapshot.
  class Navigation
    EDITS = %w[set_address_name set_addresses_names set_bookmark unset_bookmark set_comment set_inline_comment goto_address].freeze
    SESSION_READS = %w[comment inline_comment list_bookmarks current_address].freeze
    NAME_READS = %w[address_name list_names list_procedures search_procedures procedure_address
      procedure_info current_procedure resolve_containing_procedure].freeze
    NAMES = (EDITS + %w[
      list_documents current_document current_address current_procedure get_navigation_context inspect_address_context
      list_segments list_names list_strings search_strings list_bookmarks address_name comment inline_comment
      next_address prev_address read_bytes address_to_file_offset binary_overview list_procedures search_procedures
      procedure_address procedure_info resolve_containing_procedure
    ]).freeze
    PROVIDER = { "id" => "railit-file", "name" => "RAILIT static document", "version" => "1" }.freeze
    LIMITS = [
      "File-backed bytes only. No runtime memory, relocation fixups or instruction decoding.",
      "Names and procedures use symbol tables where supported. Annotations live only in this session."
    ].freeze

    def self.description(name)
      description = {
        "goto_address" => "Move the private cursor to a mapped address.",
        "next_address" => "Return the next byte address within a mapped region.",
        "prev_address" => "Return the previous byte address within a mapped region.",
        "list_names" => "List declared and session-assigned names.",
        "list_procedures" => "List procedure candidates from ELF symbols and Mach-O text symbols.",
        "search_procedures" => "Filter declared procedure names by literal or Ruby regex.",
        "procedure_info" => "Read a symbol and its declared extent where available.",
        "binary_overview" => "Count file mappings, strings and declared procedure candidates.",
        "list_strings" => "List candidate text in mapped file regions.",
        "list_segments" => "List declared file-backed segments or the flat file range.",
        "current_document" => "Return the open file name.",
        "current_procedure" => "Return the name of the procedure at the private cursor.",
        "current_address" => "Return the private cursor address.",
        "list_bookmarks" => "List this session’s bookmarks."
      }.fetch(name) { Session::IMPORTED.fetch(name).first }
      "Local file snapshot. #{description}"
    end

    def initialize(target, settings)
      @subject = target.subject
      raise Error, "Open a local file first." unless @subject&.dig("identity", "kind") == "file"
      @path, @document = @subject.values_at("local_path", "name")
      bytes = Rea.read(@path, limit: Analysis::MAX_FILE_BYTES)
      raise Error, "Target changed since open_binary." unless Digest::SHA256.hexdigest(bytes) == target.sha256
      @image = Image.new(bytes)
      @cursor = @image.entry
      @settings = settings
      @names = @image.names.dup
      @comments, @inline, @bookmarks = {}, {}, {}
    end

    def call(operation, args)
      raise Error, "Choose the active document." unless args.fetch("document", @document) == @document
      address = args.key?("address") ? parse(args["address"]) : @cursor
      if operation == "get_navigation_context"
        return { "result" => { "document" => @document, "address" => hex(@cursor), "procedure" => containing(@cursor)&.fetch("name") } }
      end
      return { "result" => context(address) } if operation == "inspect_address_context"
      value = perform(operation, address, args)
      limits = LIMITS.dup
      limits << "Lengths use declared symbol sizes. No basic blocks or local variables were analyzed." if operation == "procedure_info"
      limits << "The first slice is selected in a universal image." if @image.slice.positive?
      if %w[list_strings search_strings].include?(operation) && value.any? { |row| row["value_truncated"] }
        limits << "Search uses entire runs. Values marked value_truncated show the first 256 characters."
      end
      annotated = EDITS.include?(operation) || SESSION_READS.include?(operation) ||
        (NAME_READS.include?(operation) && @names != @image.names)
      Evidence.create(@subject, operation, value, provider: PROVIDER, parameters: args, limitations: limits,
        authority: annotated ? "analyst-inference" : "shipped-artifact")
    end

    private

    def perform(operation, address, args)
      case operation
      when "current_document" then @document
      when "list_documents" then [@document]
      when "current_address" then hex(@cursor)
      when "current_procedure" then containing(@cursor)&.fetch("name") || raise(Error, "No procedure at cursor.")
      when "goto_address"
        mapped(address)
        hex(@cursor = address)
      when "next_address", "prev_address"
        delta = operation == "next_address" ? 1 : -1
        mapped(address)
        mapped(address + delta)
        hex(address + delta)
      when "read_bytes" then read(address, args.fetch("length", 16))
      when "address_to_file_offset"
        offset = mapped(address).file_offset(address)
        { "address" => hex(address), "file_offset" => offset, "provider_file_offset" => offset - @image.slice,
          "source_path" => @path, "image_base_file_offset" => @image.slice }
      when "list_segments" then @image.regions.map(&:describe)
      when "binary_overview" then overview
      when "list_names" then pairs(@names, args)
      when "list_strings", "search_strings" then select(strings, args)
      when "list_procedures", "search_procedures" then select(pairs(@names.slice(*@image.functions.keys), args), args)
      when "resolve_containing_procedure" then resolution(address)
      when "procedure_address" then hex(procedure(args.fetch("procedure")))
      when "procedure_info"
        entry = procedure(args.fetch("procedure"))
        identity(entry).except("address").merge("entrypoint" => hex(entry), "length" => @image.functions.fetch(entry),
          "basicblock_count" => 0, "signature" => nil, "locals" => [])
      when "address_name" then @names[address]
      when "comment" then @comments[address]
      when "inline_comment" then @inline[address]
      when "list_bookmarks" then bookmarks
      when "set_addresses_names"
        names = args.fetch("names")
        raise Error, "Supply address/name pairs." unless names.is_a?(Hash) && names.any? && names.size <= 4096
        names.to_h do |key, value|
          begin
            [key, annotate(@names, parse(key), value)]
          rescue Error
            [key, false]
          end
        end
      when "set_address_name" then annotate(@names, address, args.fetch("name"))
      when "set_comment" then annotate(@comments, address, args.fetch("comment"))
      when "set_inline_comment" then annotate(@inline, address, args.fetch("comment"))
      when "set_bookmark"
        mapped(address)
        label = args.fetch("name", @bookmarks[address])
        raise Error, "Invalid bookmark name." unless label.nil? || (label.is_a?(String) && label.bytesize <= 4096)
        @bookmarks[address] = label == "" ? nil : label
        true
      when "unset_bookmark"
        mapped(address)
        @bookmarks.delete(address)
        true
      else raise Error, "Unknown document operation."
      end
    end

    def parse(text)
      raise Error, "Supply a hexadecimal address." unless text.is_a?(String) && /\A0x[0-9a-f]{1,16}\z/i.match?(text)
      text.to_i(16)
    end

    def hex(address)
      raise Error, "Empty document has no cursor." unless address
      "0x#{address.to_s(16)}"
    end

    def mapped(address)
      raise Error, "Address is outside file-backed regions." unless address && (region = @image.locate(address))
      region
    end

    def read(address, count)
      raise Error, "Invalid read length." unless count.is_a?(Integer) && count.between?(1, 2_605_056)
      region = mapped(address)
      data = @image.bytes.byteslice(region.file_offset(address), [region.finish - address, count].min)
      { "address" => hex(address), "requested_bytes" => count, "returned_bytes" => data.size,
        "bytes_hex" => data.unpack1("H*"), "complete" => data.size == count }
    end

    def annotate(table, address, value)
      mapped(address)
      raise Error, "Use a text annotation of at most 4096 bytes." unless value.is_a?(String) && value.bytesize <= 4096 && !value.include?("\0")
      if value.empty?
        table.delete(address)
        table[address] = @image.names[address] if table.equal?(@names) && @image.names.key?(address)
      else
        table[address] = value
      end
      true
    end

    def bookmarks
      @bookmarks.sort.map { |address, label| { "address" => hex(address), "name" => label } }
    end

    def pairs(table, args)
      table = table.slice(parse(args["address"])) if args.key?("address")
      table.sort.map { |address, name| { "address" => hex(address), "value" => name } }
    end

    def select(rows, args)
      return rows.select { |item| item["address"] == hex(parse(args["address"])) } if args["address"]
      return rows unless args.key?("pattern")
      text = args.fetch("pattern")
      raise Error, "Choose a nonempty pattern up to 4096 bytes." unless text.is_a?(String) && text.bytesize.between?(1, 4096)
      case args.fetch("mode", "literal")
      when "literal" then text = Regexp.escape(text)
      when "regex" then nil
      else raise Error, "Choose literal or regex."
      end
      timeout = @settings["regex.matching_deadline_ms"] / 1000.0
      pattern = Regexp.new(text, args["case_sensitive"] ? 0 : Regexp::IGNORECASE, timeout: timeout)
      deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
      rows.select do |row|
        raise Error, "Pattern deadline exceeded." if Process.clock_gettime(Process::CLOCK_MONOTONIC) > deadline
        pattern.match?(search_value(row))
      end
    rescue RegexpError, Regexp::TimeoutError
      raise Error, "Invalid pattern or matching deadline exceeded."
    end

    # Decode a long run only while matching it, from the same bounded snapshot.
    # The index and retained Evidence keep only the small preview.
    def search_value(row)
      return row["value"] unless row["value_truncated"]
      address = parse(row["address"])
      region = mapped(address)
      length = row["string"]["byte_length"]
      raise Error, "Invalid string range." unless length.between?(1, region.finish - address)
      bytes = @image.bytes.byteslice(region.file_offset(address), length)
      encoding = row["string"]["encoding"]
      encoding == "utf-8" ? bytes.force_encoding("UTF-8") : bytes.encode("UTF-8", encoding)
    end

    def strings
      @strings ||= begin
        size = @image.bytes.bytesize
        scan = FileStrings.new(4, %w[utf-8 utf-16le], 0, size, size).scan(StringIO.new(@image.bytes), @path)
        scan["strings"].filter_map do |item|
          offset = item["offset"]
          address = @image.original_address(offset)
          next unless address
          after = offset + item["byte_length"]
          region = mapped(address)
          next if address + item["byte_length"] > region.finish
          terminator = item["encoding"] == "utf-8" ? "\0" : "\0\0"
          terminated = after + terminator.size <= region.offset + region.length && @image.bytes.byteslice(after, terminator.size) == terminator
          item.slice("value", "value_truncated").merge("address" => hex(address),
            "string" => { "encoding" => item["encoding"], "encoding_status" => "inferred",
                          "termination" => terminated ? "present_or_not_required" : "missing", "byte_length" => item["byte_length"] })
        end
      end
    end

    def procedure(value)
      raise Error, "Supply a symbol or address." unless value.is_a?(String)
      return parse(value) if value.match?(/\A0x[0-9a-f]+\z/i) && @image.functions.key?(parse(value))
      candidates = @image.functions.keys.select { |a| @names[a] == value }
      raise Error, "No unique procedure with that name." unless candidates.one?
      candidates.first
    end

    def identity(entry)
      length = @image.functions.fetch(entry)
      body = if length.positive? && @image.locate(entry)&.include?(entry + length - 1)
        { "available" => true, "provenance" => "declared symbol size", "ranges" => [{ "start" => hex(entry), "end" => hex(entry + length - 1) }],
          "total_bytes" => length, "span_bytes" => length, "non_contiguous" => false, "contains_entry" => true }
      else
        { "available" => false, "reason" => "No verified symbol size." }
      end
      { "address" => hex(entry), "name" => @names.fetch(entry), "classification" => nil, "symbol" => nil, "body" => body }
    end

    def containing(address)
      return unless address && @image.locate(address)
      entry = @image.functions.keys.select { |a| a == address || (a < address && a + @image.functions[a] > address) }.max
      identity(entry) if entry
    end

    def resolution(address)
      info = containing(address)
      row = { "query_address" => hex(address), "found" => !!info, "procedure" => info }
      row["reason"] = @image.locate(address) ? "not_in_procedure" : "outside_segments" unless info
      row
    end

    def context(address)
      values = { "name" => @names[address], "procedure" => resolution(address), "comment" => @comments[address],
                 "inline_comment" => @inline[address], "bookmarks" => bookmarks.select { |r| r["address"] == hex(address) } }
      values.transform_values { |v| { "state" => "available", "value" => v } }.merge("address" => hex(address), "document" => @document)
    end

    def overview
      regions = @image.regions
      { "document" => @document, "segment_count" => regions.size, "procedure_count" => @image.functions.size,
        "string_count" => strings.size, "inventory_coverage" => { "scope" => "provider_inventory", "discovery_coverage" => "unknown" },
        "segments" => regions.map { |r| r.describe.slice("name", "start", "end").merge("length" => r.length) } }
    end
  end
end
