module Rea
  module Output
    extend self

    FORMATS = %w[json jsonl csv tsv yaml md toon].freeze
    MISSING = Object.new.freeze

    def render(value, command:, duration_ms:, format: "json", filter: nil, columns: nil, full: false,
               token_count: false, token_limit: nil, token_offset: nil)
      paths = filter ? Filter.parse(filter) : []
      meta = { "command" => command, "duration" => "#{duration_ms}ms" }
      window = token_limit || token_offset
      if %w[csv tsv].include?(format)
        raise Error, "Token controls require a document format." if token_count || window
        return delimited(value, paths, columns, format, meta)
      end
      raise Error, "--columns requires --format csv or tsv." if columns
      raise Error, "Token windows require TOON or Markdown." if window && !%w[md toon].include?(format)
      selected = paths.empty? ? value : Filter.apply(value, paths)
      if window && !token_count && !selected.equal?(MISSING)
        text = format == "md" ? Markdown.render(selected) : Tree.toon(selected)
        excerpt, following = Tokens.window(text, token_offset || 0, token_limit)
        return excerpt || text unless full
        selected = excerpt if excerpt
        meta["nextOffset"] = following if following
      end
      if full
        value = { "ok" => true, "data" => value, "meta" => meta }
        selected = value.merge("data" => selected)
        selected.delete("data") if selected["data"].equal?(MISSING)
      elsif selected.equal?(MISSING)
        selected = {}
      end
      text = case format
      when "json" then JSON.generate(selected)
      when "jsonl" then json_lines(value, selected, filter, full)
      when "yaml" then Tree.yaml(selected) + "\n\n"
      when "toon" then Tree.toon(selected)
      when "md" then Markdown.render(selected)
      else raise Error, "Choose an output format from #{FORMATS.join(", ")}."
      end
      return text unless token_count
      Tokens.count(text.end_with?("\n") ? text : text + "\n").to_s
    end

    # Estimate output size using tokenx's word, punctuation and whitespace rules.
    # The estimate is independent of any particular model's tokenizer.
    module Tokens
      extend self

      SEGMENT = /([[:space:]\uFEFF]+)|([.,!?;(){}\[\]<>:\/\\|@#$%^&*+=`~_"-]+)|([^[:space:]\uFEFF.,!?;(){}\[\]<>:\/\\|@#$%^&*+=`~_"-]+)/
      LANGUAGE = { /[äöüßẞ]/i => 3, /[éèêëàâîïôûùüÿçœæáíóúñ]/i => 4.5, /[ąćęłńóśźżěščřžýůúďťň]/i => 2.5,
                   /[а-яё]/i => 6, /[ά-ώ]/i => 3, /\A\p{Extended_Pictographic}[\p{Extended_Pictographic}\p{Emoji_Component}]*\z/ => 0.9 }.freeze

      def count(text)
        total = 0
        punctuated = false
        text.scan(SEGMENT) do |space, punctuation, word|
          tokens = if space
            space.match?(/\n./m) || (!punctuated && space.end_with?("\n")) ? 1 : 0
          elsif punctuation
            (punctuation.size + 5) / 6
          else
            weight(word)
          end
          yield(space || punctuation || word, total, tokens) if block_given?
          total += tokens
          punctuated = punctuation
        end
        total
      end

      def weight(word)
        return (word.size + 2) / 3 if /\A\d+\z/.match?(word)
        return 1 if /\A[a-z]{1,8}\z/.match?(word)
        unless word.ascii_only?
          if /[\p{Han}\p{Hangul}\u3000-\u30ff\uff00-\uffef]/.match?(word)
            kana = word.count("\u3040-\u30ff")
            hangul = word.count("\uac00-\ud7af\u1100-\u11ff\u3130-\u318f\ua960-\ua97f\ud7b0-\ud7ff")
            return ((word.size - kana - hangul) / 1.2 + kana / 1.35 + hangul / 1.65).ceil
          end
          language = LANGUAGE.find { |pattern, _| pattern.match?(word) }
          return word.size.fdiv(language.last).ceil if language
        end
        (word.size + 6) / 7
      end

      def window(text, start, limit)
        finish = limit ? start + limit : Float::INFINITY
        excerpt = +""
        total = count(text) do |segment, from, size|
          next if from >= finish || (from < start && from + size <= start)
          left = from < start ? ((start - from).fdiv(size) * segment.length).round : 0
          right = from + size > finish ? ((finish - from).fdiv(size) * segment.length).round : segment.length
          excerpt << segment[left...right]
        end
        return if start.zero? && finish >= total
        last = [finish, total].min
        excerpt.clear if start >= last
        ["#{excerpt}\n[truncated: showing tokens #{[start, last].min}–#{last} of #{total}]", (last if last < total)]
      end
    end

    module Filter
      extend self

      # Tokenize bracketed slices before splitting on commas.
      def parse(expression)
        paths = [[]]
        expression.scan(/\[[^\[\]]*\]|[^.,\[\]]+|[\[\],]/) do |token|
          case token
          when "," then paths << []
          when "[", "]" then raise Error, "Unmatched bracket in --filter-output."
          when /\A\[/ then paths.last << bounds(token[1...-1])
          else paths.last << token
          end
        end
        paths.reject(&:empty?)
      end

      def bounds(text)
        parts = text.split(",", -1).map(&:strip)
        if parts.length > 2 || parts.any? { |part| !part.empty? && !/\A-?(?:\d+\.?\d*|\.\d+)\z/.match?(part) }
          raise Error, "Invalid slice in --filter-output."
        end
        first, last = parts.map { |part| part.to_f unless part.empty? }
        if parts.size == 1 && first
          raise Error, "Array indices must be integers." unless first.finite? && first == first.to_i
          first.to_i
        else
          (first || 0).truncate...last&.truncate
        end
      rescue FloatDomainError
        raise Error, "Invalid slice in --filter-output."
      end

      def apply(value, paths)
        if value.is_a?(Array) && paths.all? { |path| path.first.is_a?(String) }
          return value.map do |item|
            result = apply(item, paths)
            result unless result.equal?(MISSING)
          end
        end
        if value.is_a?(Hash) && paths.size == 1 && paths.first.size == 1
          key = paths.first.first
          item = value.fetch(key, MISSING)
          return item unless item.is_a?(Hash) || item.is_a?(Array)
        end
        project(value, paths)
      end

      def project(value, paths)
        return value if paths.any?(&:empty?)
        if value.is_a?(Array) && paths.any? { |path| !path.first.is_a?(String) }
          return slices(value, paths)
        end
        groups = paths.select { |path| path.first.is_a?(String) }.group_by(&:first)
        groups.keys.sort.each_with_object({}) do |key, result|
          if value.is_a?(Hash) && value.key?(key)
            child = value[key]
          elsif value.is_a?(Array) && key == "length"
            child = value.size
          elsif value.is_a?(Array) && key.match?(/\A(?:0|[1-9]\d*)\z/) && key.to_i < value.size
            child = value[key.to_i]
          else
            next
          end
          tails = groups[key].map { |path| path.drop(1) }
          next unless tails.any?(&:empty?) || child.is_a?(Array) || child.is_a?(Hash)
          result[key] = project(child, tails)
        end
      end

      def slices(value, paths)
        # Merge overlapping projections at their original index, then emit in source order.
        indexes = Hash.new { |h, i| h[i] = [] }
        size = value.size
        paths.each do |segment, *tail|
          if segment.is_a?(Range)
            first, last = [segment.begin, segment.end || size].map { |i| (i.negative? ? size + i : i).clamp(0, size) }
            return value[first...last].map { |item| project(item, [tail]) } if paths.one?
            (first...last).each { |i| indexes[i] << tail }
          else
            raise Error, "Array slices cannot be combined with length." if segment == "length"
            next if segment.is_a?(String) && !segment.match?(/\A(?:0|[1-9]\d*)\z/)
            i = segment.to_i
            i += size if i.negative?
            indexes[i] << tail if i.between?(0, size - 1)
          end
        end
        indexes.keys.sort.map { |index| project(value[index], indexes[index]) }
      end
    end

    private

    def collections(document, full)
      found = {}
      [[], ["page"], ["normalized_result"], %w[normalized_result page]].each do |path|
        path = ["data"] + path if full
        object = path.reduce(document) { |v, key| v[key] if v.is_a?(Hash) }
        found[path] = object if object.is_a?(Array) && path.last != "page"
        next unless object.is_a?(Hash)
        %w[rows items records occurrences].each do |key|
          found[path + [key]] = object[key] if object[key].is_a?(Array)
        end
      end
      found
    end

    def json_lines(source, selected, filter, full)
      matches = collections(selected, full)
      raise Error, "Select exactly one JSON Lines record collection with --filter-output." unless matches.size == 1
      path, rows = matches.first
      lines = +""
      rows.each do |row|
        raise Error, "JSON Lines reserves the $rea field for control records." if row.is_a?(Hash) && row.key?("$rea")
        lines << JSON.generate(row) << "\n"
      end
      return lines if path.empty?
      original = collections(source, full)
      context = original.keys.reduce(source) { |doc, keys| without_rows(doc, selected, keys, filter) }
      info = { path: path, emitted: rows.length, source: original[path]&.length, filter: filter }.compact
      lines << JSON.generate("$rea" => "jsonl/v1", "type" => "metadata", "records" => info, "context" => context) << "\n"
    end

    def without_rows(source, selected, path, filter)
      key, *rest = path
      copy = source.dup
      if filter && copy["evidence_id"].is_a?(String) && copy.key?("normalized_result")
        selected&.key?("raw_result") ? copy["raw_result"] = selected["raw_result"] : copy.delete("raw_result")
      end
      if rest.empty?
        copy.delete(key)
      else
        copy[key] = without_rows(source[key], selected&.[](key), rest, filter)
      end
      copy
    end

    def delimited(value, paths, columns, format, meta)
      require "csv"
      path = paths.first
      fields = columns.is_a?(String) ? columns.split(",", -1).map(&:strip) : Array(columns)
      if fields.empty? || fields.any?(&:empty?) || fields.uniq != fields
        raise Error, "Use --columns with unique comma-separated field names."
      end
      unless paths.one? && path.all?(String)
        raise Error, "--filter-output must select exactly one row array by field name."
      end
      owners = {}
      rows = path.reduce(value) do |object, key|
        break unless object.is_a?(Hash)
        owners.merge!(object)
        object[key]
      end
      raise Error, "Choose an array of objects." unless rows.is_a?(Array) && rows.all?(Hash)
      header = { version: 1, format: format, **meta, selected_path: path }
      %w[coverage source_coverage source_complete view limitations unknowns].each { |key| header[key] = owners[key] }
      header[:provenance] = owners.slice("parent_evidence_id", "parent_operation", "parent_digest", "inventory_evidence_ids")
      header[:pagination] = owners.slice("offset", "limit", "total", "next_offset", "truncated", "pagination")
      separator, ending = format == "csv" ? [",", "\r\n"] : ["\t", "\n"]
      output = "# rea-delimited-v1 #{JSON.generate(header)}#{ending}"
      csv = CSV.new(StringIO.new(output, "a"), col_sep: separator, row_sep: ending, quote_empty: false)
      csv << fields.map { |key| cell(key) }
      rows.each { |row| csv << fields.map { |key| cell(row[key]) } }
      output
    end

    def cell(value)
      if value.is_a?(String) && /\A(?:[\x00-\x20]*[=+\-@]|[\t\r])/.match?(value)
        raise Error, "CSV/TSV refuses spreadsheet formulas. Use JSON to preserve all text."
      end
      raise Error, "CSV/TSV cells must be scalar." if value.is_a?(Array) || value.is_a?(Hash)
      value
    end

    module Tree
      extend self

      def yaml(item)
        return JSON.generate(item) if container?(item) && item.empty?
        case item
        when Hash
          item.map do |key, value|
            label = yaml_text(key)
            body = yaml(value)
            container?(value) && !value.empty? ? "#{label}:\n#{indent(body)}" : "#{label}: #{body}"
          end.join("\n")
        when Array then item.map { |value| "- #{indent(yaml(value)).delete_prefix("  ")}" }.join("\n")
        when String then yaml_text(item)
        else JSON.generate(item)
        end
      end

      def toon(item, key = nil)
        name = key && toon_key(key)
        label = "#{name}: " if key
        if item.is_a?(Hash)
          fields = table_fields(item.values) if item.size > 1
          if fields
            rows = item.map { |k, v| "#{toon_key(k)}: #{leaves(v, fields).join(",")}" }
            return "#{name}[#{item.size}:]{#{column_names(fields)}}:\n#{indent(rows.join("\n"))}"
          end
          body = item.map { |k, v| toon(v, k) }.join("\n")
          return body unless key
          return item.empty? ? "#{name}:" : "#{name}:\n#{indent(body)}"
        end
        return "#{label}#{key ? toon_cell(item) : text(item)}" unless item.is_a?(Array)
        return "#{label}[]" if item.empty?
        heading = "#{name}[#{item.size}]"
        if item.none? { |v| container?(v) }
          return "#{heading}: #{item.map { |v| toon_cell(v) }.join(",")}"
        end
        fields = table_fields(item)
        if fields
          heading << "{#{column_names(fields)}}"
          rows = item.map { |row| leaves(row, fields).join(",") }
        else
          rows = item.map do |v|
            body = container?(v) ? toon(v) : toon_cell(v)
            body.empty? ? "-" : "- #{indent(body).delete_prefix("  ")}"
          end
        end
        "#{heading}:\n#{indent(rows.join("\n"))}"
      end

      def text(item)
        item.is_a?(String) ? item : JSON.generate(item)
      end

      def container?(value)
        value.is_a?(Hash) || value.is_a?(Array)
      end

      private

      def indent(body)
        body.gsub(/^/, "  ")
      end

      # Quoted JSON scalars are valid YAML and keep ambiguous values such as "null" strings.
      def yaml_text(value)
        if value.match?(/\A[A-Za-z_][a-zA-Z0-9_ .\/-]*\z/) && !value.end_with?(" ") &&
            !value.match?(/\A(?:true|false|null|y|yes|n|no|on|off)\z/i)
          value
        else
          JSON.generate(value)
        end
      end

      def toon_key(key)
        /\A[A-Za-z_][\w.]*\z/.match?(key) ? key : JSON.generate(key)
      end

      def toon_cell(value)
        if value.is_a?(String) && !value.empty? && !value.match?(/\A[-# ]| \z|[\x00-\x1f:,"\\\[\]{}]/) &&
            !value.match?(/\A(?:true|false|null|\+?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)\z/)
          value
        else
          JSON.generate(value)
        end
      end

      # A TOON table needs the same field tree and scalar leaves in every row.
      def table_fields(rows)
        first = rows.first
        return unless first.is_a?(Hash) && !first.empty?
        return unless rows.all? { |r| r.is_a?(Hash) && r.size == first.size }
        first.keys.to_h do |key|
          values = rows.map { |row| row.fetch(key) { return } }
          nested = values.any? { |v| container?(v) }
          [key, nested ? (table_fields(values) || return) : nil]
        end
      end

      def column_names(fields)
        fields.map { |key, child| child ? "#{toon_key(key)}{#{column_names(child)}}" : toon_key(key) }.join(",")
      end

      def leaves(row, fields)
        fields.flat_map { |key, child| child ? leaves(row[key], child) : toon_cell(row[key]) }
      end
    end

    module Markdown
      extend self

      ENTITIES = { "&" => "&amp;", "<" => "&lt;", ">" => "&gt;", ":" => "&#58;", ";" => "&#59;" }.freeze

      def render(value, path = [])
        if value.is_a?(Hash) && value.values.any? { |child| Tree.container?(child) }
          return value.map { |key, child| render(child, path + [key]) }.join("\n\n")
        end
        heading = "## #{escape(path.join("."), prose: true)}\n\n" unless path.empty?
        body = if value.is_a?(Hash)
          table(%w[Key Value], value.to_a)
        elsif value.is_a?(Array) && value.all?(Hash) && value.any? { |row| !row.empty? }
          keys = value.flat_map(&:keys).uniq
          if keys.size * value.size > 4 * value.sum(&:size)
            table(["Record"], value.map { |item| [item] })
          else
            table(keys, value.map { |row| keys.map { |k| row.fetch(k, "") } })
          end
        else
          escape(Tree.text(value), prose: true)
        end
        "#{heading}#{body}"
      end

      def table(headers, rows)
        cells = [headers, *rows].map { |r| r.map { |item| escape(Tree.text(item)) } }
        widths = cells.transpose.map do |column|
          lengths = column.map(&:length)
          lengths.max * cells.size > 4 * lengths.sum ? 1 : lengths.max
        end
        lines = cells.map do |row|
          values = row.each_with_index.map { |v, i| v.ljust(widths[i]) }
          "| #{values.join(" | ")} |"
        end
        lines.insert(1, "|#{widths.map { |width| "-" * (width + 2) }.join("|")}|").join("\n")
      end

      def escape(text, prose: false)
        raise Error, "Markdown cannot represent NUL characters." if text.include?("\0")
        escaped = text.gsub(/(?<=[\p{L}\p{N}])(_+)(?=[\p{L}\p{N}])|[\\|`*\[\]~{}#_]/) do |part|
          $1 || "\\#{part}"
        end
        escaped.gsub!(/[&<>:]|;(?=-?[)(])/, ENTITIES)
        escaped.gsub!(/(?<=[xXB8]-)\)/, "&#41;")
        escaped.gsub!(/\r\n?|\n/, "<br>")
        if prose
          escaped.sub!(/\A(\s*)([-+=])/) { "#{$1}\\#{$2}" }
          escaped.sub!(/\A(\s*\d{1,9})([.)])(?=\s|$)/) { "#{$1}\\#{$2}" }
        end
        escaped.gsub(/\A[\t \p{Z}\ufeff]+|[\t \p{Z}\ufeff]+\z/) { |edge| edge.codepoints.map { |c| "&##{c};" }.join }
      end
    end
  end
end
