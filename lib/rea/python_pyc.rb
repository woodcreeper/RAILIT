# frozen_string_literal: true

module Rea
  # Read only the pinned CPython wire layouts. Values are inert records, and
  # the bytecode field is opaque. No interpreter or object loader is involved.
  class PythonPyc
    NAMES = %w[inspect_python_pyc].freeze
    PROVIDER = { "id" => "rea-python-pyc", "name" => "REA CPython pyc parser", "version" => "1" }.freeze
    LIMITS = {
      "max_file_bytes" => [16 << 20, 16..(64 << 20)], "max_objects" => [16_384, 1..65_536],
      "max_depth" => [64, 1..256], "max_string_bytes" => [1 << 20, 1..(8 << 20)]
    }.freeze
    VERSIONS = {
      (3392..3394) => "3.7", (3400..3401) => "3.8", (3410..3413) => "3.8", (3420..3425) => "3.9",
      (3430..3439) => "3.10", (3494..3495) => "3.11", (3500..3531) => "3.12", (3550..3571) => "3.13",
      (3627..3627) => "3.14", (3666..3666) => "3.15"
    }.freeze
    CONTAINERS = { ")" => "tuple", "(" => "tuple", "[" => "list", "<" => "set", ">" => "frozenset", ":" => "slice" }.freeze
    Value = Struct.new(:kind, :data, :size, :children, :summary, :key, :expanded)

    def self.call(name, args)
      new(args).report(name)
    end

    def initialize(args)
      @caller = args.fetch("path")
      @params = LIMITS.to_h do |key, (default, allowed)|
        value = args.fetch(key, default)
        raise Error, "Invalid #{key}." unless value.is_a?(Integer) && allowed.cover?(value)
        [key, value]
      end
      @path = @params["path"] = Rea.path(@caller)
      @bytes = Rea.read(@path, limit: @params["max_file_bytes"])
      @pos = 16
      @objects = @depth = 0
      @refs, @keys = [], {}
      @text, @copies = @params.values_at("max_file_bytes", "max_objects")
      @key_bytes = @text
      @work = @copies * @params["max_depth"]
    end

    def report(name)
      header = read_header
      root = read_object(0)
      raise Error, "Expected exactly one top-level code object." unless root.kind == "code" && @pos == @bytes.size
      codes = flatten(root)
      sha = Digest::SHA256.hexdigest(@bytes)
      limits = limitations(header, codes)
      result = {
        "artifact" => { "path" => @path, "sha256" => sha, "bytes" => @bytes.size }, "header" => header,
        "code_objects" => codes, "coverage" => { "status" => "complete", "objects" => @objects, "code_objects" => codes.size,
          "marshal_bytes" => @bytes.size - 16, "marshal_depth" => @depth }, "limitations" => limits
      }
      locations = [{ "kind" => "artifact-path", "path" => @path }, { "kind" => "file-offset-range", "start" => 0, "end" => 16 },
        { "kind" => "file-offset-range", "start" => 16, "end" => @bytes.size }]
      Evidence.create(Evidence.subject(@path, sha, "file"), name, result, parameters: @params, provider: PROVIDER,
        confidence: "observed", locations: locations, limitations: limits, caller_input_path: @caller)
    end

    private

    def read_header
      unless @bytes.size >= 16 && @bytes.byteslice(2, 2) == "\r\n"
        raise Error, "Expected a complete 16-byte CPython pyc header."
      end
      @magic, flags, mtime, size = @bytes.unpack("v@4V3")
      version = VERSIONS.find { |range, _| range.cover?(@magic) }&.last
      raise Error, "Unsupported CPython pyc magic #{@magic}." unless version
      @layout = if @magic < 3410 then "py37"
      elsif @magic < 3494 then "py38"
      else "py311"
      end
      hashed = flags.anybits?(1)
      { "magic" => @magic, "python_version" => version, "code_layout" => @layout, "flags" => flags,
        "hash_based" => hashed, "check_source" => flags.anybits?(2),
        "source_hash_hex" => hashed ? @bytes.unpack1("@8H16") : nil,
        "source_mtime" => hashed ? nil : mtime, "source_size" => hashed ? nil : size }
    end

    def take(size)
      start = @pos
      @pos += size
      raise Error, "Truncated pyc field." if @pos > @bytes.size
      start
    end

    def byte = @bytes.getbyte(take(1))
    def int = @bytes.unpack1("l<", offset: take(4))

    def count
      value = int
      raise Error, "Negative pyc count." if value.negative?
      value
    end

    def blob(size)
      raise Error, "Pyc value exceeds max_string_bytes." if size > @params["max_string_bytes"]
      @bytes.byteslice(take(size), size)
    end

    def read_object(depth)
      @objects += 1
      raise Error, "Pyc exceeds max_objects." if @objects > @params["max_objects"]
      raise Error, "Pyc exceeds max_depth." if depth > @params["max_depth"]
      @depth = depth if depth > @depth
      tag = byte
      kind = (tag & 127).chr
      return @refs[count] || raise(Error, "Invalid pyc reference.") if kind == "r"
      if tag.anybits?(128) && !"0NFTS.".include?(kind)
        slot = @refs.size
        @refs << nil
      end
      value = decode(kind, depth + 1, slot)
      @refs[slot] = value if slot && value.kind != "null"
      value
    end

    def decode(tag, depth, slot)
      case tag
      when "0" then Value.new("null")
      when "N" then Value.new("none")
      when "T", "F" then Value.new("bool", tag == "T")
      when "." then Value.new("ellipsis")
      when "S" then Value.new("stopiter")
      when "i", "I"
        number = tag == "i" ? int : @bytes.unpack1("q<", offset: take(8))
        Value.new("int", number, number.abs.bit_length)
      when "l" then long_integer
      when "f", "g" then Value.new("float", number(tag == "f"))
      when "x", "y" then Value.new("complex", [number(tag == "x"), number(tag == "x")])
      when "s" then Value.new("bytes", blob(count))
      when "z", "Z", "a", "A", "u", "t"
        data = blob(%w[z Z].include?(tag) ? byte : count)
        size = data.size
        text = if tag == "u" || tag == "t"
          data.force_encoding("UTF-8")
        else
          data.force_encoding("ISO-8859-1").encode("UTF-8")
        end
        raise Error, "Invalid UTF-8 in pyc string." unless text.valid_encoding?
        Value.new("str", text, size)
      when "c" then code(depth)
      when "{" then dictionary(depth, slot)
      when *CONTAINERS.keys then sequence(tag, depth, slot)
      else raise Error, "Unsupported pyc value tag."
      end
    end

    # A long is a signed count of base-2^15 digits. Large constants need only
    # their bit length and an identity, never a decimal expansion.
    def long_integer
      signed = int
      digits = signed.abs
      data = blob(digits * 2)
      number = last = 0
      digits.times do |i|
        last = data.unpack1("v", offset: i * 2)
        raise Error, "Invalid pyc integer digit." if last >= 0x8000
        number |= last << (15 * i) if digits <= 18
      end
      raise Error, "Unnormalized pyc integer." if digits.positive? && last.zero?
      bits = digits.zero? ? 0 : (digits - 1) * 15 + last.bit_length
      value = bits > 256 ? [signed, Digest::SHA256.hexdigest(data)] : (signed.negative? ? -number : number)
      Value.new("int", value, bits)
    end

    def number(text)
      return @bytes.unpack1("E", offset: take(8)) unless text
      length = byte
      raw = @bytes.byteslice(take(length), length)
      case raw
      when /\A[+-]?inf(?:inity)?\z/i then raw.start_with?("-") ? -Float::INFINITY : Float::INFINITY
      when /\A[+-]?nan\z/i then Float::NAN
      when /\A[+-]?(?:\d+\.?\d*|\.\d+)(?:e[+-]?\d+)?\z/i then raw.to_f
      else raise Error, "Invalid pyc float."
      end
    end

    def sequence(tag, depth, slot)
      raise Error, "Slice requires a newer CPython layout." if tag == ":" && @magic < 3608
      size = case tag
      when ")" then byte
      when ":" then 3
      else count
      end
      raise Error, "Pyc sequence exceeds max_objects." if size > @params["max_objects"] - @objects
      value = Value.new(CONTAINERS.fetch(tag), nil, nil, [], nil, :busy)
      @refs[slot] = value if slot && !%w[> :].include?(tag)
      seen = {} if tag == "<" || tag == ">"
      size.times do
        item = read_object(depth)
        return item if tag == ":" && item.kind == "null"
        raise Error, "Null item in pyc sequence." if item.kind == "null"
        if seen
          key = key_for(item)
          next if seen[key]
          seen[key] = true
        end
        value.children << item
      end
      value.key = nil
      value
    end

    def dictionary(depth, slot)
      value = Value.new("dict", nil, nil, [])
      @refs[slot] = value if slot
      indexes = {}
      loop do
        key = read_object(depth)
        break if key.kind == "null"
        item = read_object(depth)
        break if item.kind == "null"
        at = indexes[key_for(key)] ||= value.children.size
        value.children[at] ||= key
        value.children[at + 1] = item
      end
      value
    end

    # Intern scalar keys and child IDs so shared tuples never expand into
    # unbounded nested strings. Mutable and cyclic keys are not admitted.
    def key_for(value, depth = 0)
      raise Error, "Invalid recursive pyc key." if value.key == :busy || depth > @params["max_depth"]
      return value.key if value.key
      value.key = :busy
      data = value.data
      descriptor = case value.kind
      when "list", "dict", "set" then raise Error, "Unhashable pyc key."
      when "tuple", "frozenset", "slice", "code"
        children = value.children.map { |item| key_for(item, depth + 1) }
        children.sort! if value.kind == "frozenset"
        value.expanded = 1 + value.children.sum { |child| child.expanded + child.expanded.to_s.size + 2 }
        data = data.except("filename", "qualname", "stacksize", "localspluskinds_hex") if value.kind == "code"
        [value.kind, data, children]
      when "bool" then [:numeric, data ? 1 : 0]
      when "int" then [:numeric, data]
      when "float", "complex"
        real, imag = value.kind == "complex" ? data : [data, 0.0]
        if real.nan? || imag.nan?
          [:nan, value.object_id]
        elsif imag.zero?
          [:numeric, real.finite? && real == real.to_i ? real.to_i : real]
        else
          [:complex, real, imag]
        end
      when "str", "bytes"
        value.expanded = data.bytesize * 2 + data.bytesize.to_s.size + 2
        [value.kind, data]
      else [value.kind, data]
      end
      value.expanded ||= value.kind == "int" ? 1 + (value.size / 3) : 1
      raise Error, "Pyc key exceeds max_string_bytes." if value.expanded > @params["max_string_bytes"]
      stored = value.children ? 2 + value.children.length * 4 : value.expanded
      raise Error, "Pyc keys exceed max_file_bytes." if (@key_bytes -= stored).negative?
      value.key = @keys[descriptor] ||= @keys.size
    end

    def field(depth, kind)
      item = read_object(depth)
      raise Error, "Expected pyc #{kind} field." unless item.kind == kind
      item
    end

    def charge_rows(count)
      raise Error, "Pyc report exceeds max_objects." if (@copies -= count).negative?
    end

    def charge_text(text)
      raise Error, "Reported pyc names exceed max_file_bytes." if text && (@text -= text.bytesize).negative?
      text
    end

    def names(depth)
      items = field(depth, "tuple").children
      charge_rows(items.size)
      items.map do |item|
        raise Error, "Invalid pyc name." unless item.kind == "str"
        charge_text(item.data)
      end
    end

    def code(depth)
      modern = @layout == "py311"
      args = count
      positional = count unless @layout == "py37"
      raise Error, "Invalid positional-only argument count." if positional && positional > args
      keywords = count
      locals = count unless modern
      stack, flags = int, int
      raise Error, "Invalid pyc code fields." if @magic > 3410 && (stack.negative? || flags.negative?)
      bytes = field(depth, "bytes")
      raise Error, "Invalid pyc bytecode length." if modern && bytes.data.size.odd?
      constants = field(depth, "tuple").children
      identifiers = names(depth)
      if modern
        plus = names(depth)
        kinds = field(depth, "bytes").data
        raise Error, "Mismatched pyc local name and kind counts." unless plus.size == kinds.size
        local_count = kinds.each_byte.count { |kind| kind.anybits?(32) }
        kinds_hex = charge_text(kinds.unpack1("H*"))
      else
        variables, free, cells = names(depth), names(depth), names(depth)
        local_count = variables.size
      end
      required = args + keywords + (flags.anybits?(4) ? 1 : 0) + (flags.anybits?(8) ? 1 : 0)
      raise Error, "Pyc argument count exceeds local names." if required > local_count
      filename = charge_text(field(depth, "str").data)
      name = charge_text(field(depth, "str").data)
      qualified = charge_text(field(depth, "str").data) if modern
      first = int
      field(depth, "bytes") # line table
      field(depth, "bytes") if modern # exception table
      row = { "name" => name, "qualname" => qualified, "filename" => filename, "firstlineno" => first,
        "argcount" => args, "posonlyargcount" => positional, "kwonlyargcount" => keywords, "nlocals" => locals,
        "stacksize" => stack, "flags" => flags, "names" => identifiers, "varnames" => variables, "freevars" => free,
        "cellvars" => cells, "localsplusnames" => plus, "localspluskinds_hex" => kinds_hex,
        "bytecode" => summarize(bytes).except("kind") }
      Value.new("code", row, nil, constants)
    end

    def display_number(n)
      return "nan" if n.nan?
      return n.negative? ? "-inf" : "inf" if n.infinite?
      n.zero? && (1.0 / n).negative? ? "-0.0" : n
    end

    def summarize(item)
      return item.summary if item.summary
      value = item.data
      fields = case item.kind
      when "int" then { "bits" => item.size, "value" => item.size <= 256 ? value.to_s : nil }
      when "float" then { "value" => display_number(value) }
      when "complex" then { "real" => display_number(value[0]), "imag" => display_number(value[1]) }
      when "bool" then { "value" => value }
      when "str"
        # The reference preview uses 80 UTF-16 units and keeps scalar boundaries.
        width = 0
        preview = value.each_char.take_while { |char| (width += char.ord > 0xffff ? 2 : 1) <= 80 }.join
        { "bytes" => item.size, "truncated" => preview.bytesize < value.bytesize, "value" => preview }
      when "bytes" then { "bytes" => value.size, "sha256" => Digest::SHA256.hexdigest(value) }
      when "code" then value.slice("name", "firstlineno")
      when "tuple", "list", "set", "frozenset" then { "length" => item.children.size }
      when "dict" then { "length" => item.children.size / 2 }
      when "stopiter" then { "kind" => "other", "type" => "stopiter" }
      else {}
      end
      item.summary = { "kind" => item.kind, **fields }
    end

    def nested(code)
      seen = {}.compare_by_identity
      children = []
      pending = code.children.reverse
      until pending.empty?
        raise Error, "Pyc constant traversal exceeds the work budget." if (@work -= 1).negative?
        item = pending.pop
        next if seen[item]
        seen[item] = true
        if item.kind == "code"
          charge_rows(1)
          children << item
        elsif item.children
          pending.concat(item.children.reverse)
        end
      end
      children
    end

    def flatten(root)
      indexes = {}.compare_by_identity
      links = []
      pending = [root]
      until pending.empty?
        node = pending.pop
        next if indexes.key?(node)
        indexes[node] = links.size
        children = nested(node)
        links << children
        pending.concat(children.reverse)
      end
      indexes.map do |node, index|
        charge_rows(node.children.size)
        consts = node.children.map do |item|
          charge_text(item.data["name"]) if item.kind == "code"
          summarize(item)
        end
        node.data.merge("consts" => consts, "nested_code" => links[index].map { |item| indexes.fetch(item) })
      end
    end

    def limitations(header, codes)
      flags = header["flags"]
      rows = [
        "Bytecode is retained as length and SHA-256 only; this workflow does not decompile, disassemble, or recover source.",
        "The selected file is not executed and CPython is not invoked.",
        header["hash_based"] ? "source_hash_hex is the PEP 552 header field; the original .py is not read." :
          "source_mtime and source_size are header fields; they do not prove a matching .py is present.",
        "python_version is the pinned CPython magic table for this header, not a runtime interpreter."
      ]
      if @magic == 3410 && codes.any? { |row| row["stacksize"].negative? || row["flags"].negative? }
        rows << "Magic 3410 is shared by CPython revisions with different negative co_stacksize/co_flags constructor checks; these raw values are preserved, but this header cannot establish constructor acceptance."
      end
      if header["check_source"] && !header["hash_based"]
        rows << "The stored check_source bit is set but applies only to hash-based pycs. This pyc carries timestamp metadata."
      end
      if flags > 3
        rows << "Header flags #{flags} include unrecognized bits; only hash-based and check-source bits are decoded."
      end
      rows
    end
  end
end
