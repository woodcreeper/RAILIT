require "csv"

class Rebuild
  class Source
    attr_reader :sha256, :title, :fields, :brief, :signals

    def initialize(file)
      @signals = []
      @fields = []
      return unless file
      name = File.basename(file.original_filename)
      ext = File.extname(name).downcase
      reader = Rea::Analysis.new(entropy: !%w[.csv .json .txt .md .html .htm].include?(ext)) { |path, data| observe(path, data) }
      record = reader.call(file.path, display_path: name)
      @sha256 = record.dig("subject", "identity", "sha256")
      result = record["normalized_result"]
      if ext == ".csv"
        observe(name, File.binread(file.path, 65_537) || "".b)
        @title = File.basename(name, ".*").titleize if @fields.any?
      elsif file.size <= 2.megabytes
        observe(name, File.binread(file.path))
      end
      @title ||= result.dig("packages", 0, "name")&.tr("-_", " ")&.titleize
      if Rea::Javascript::SOURCE.match?(name)
        @title ||= File.basename(name, ext).titleize
        @signals << "JavaScript module" if result["modules"]&.any?
      end
      methods = result.fetch("calls", []).pluck("method")
      @signals << "Clipboard API" if methods.any? { |name| name.start_with?("navigator.clipboard.") }
      @signals << "Browser storage" if methods.any? { |name| name.start_with?("localStorage.") }
      exports = result.fetch("modules", []).flat_map { |mod| mod["exports"] }
      @signals << "Word count" if exports.include?("countWords")
      @signals << "Electron messages" if methods.any? { |name| name.start_with?("ipcRenderer.", "ipcMain.") }
      @signals << "Native header" if result["headers"]&.any?
      if result["tables"]
        table = result["tables"].find { |t| t["type"] == "table" }
        if table
          @fields = table.fetch("columns").reject { |c| c == "id" }
          @title = table["name"].humanize
          @signals << "SQLite table #{@title}"
        end
      elsif %w[.md .txt].include?(ext)
        raise Rea::Error, "Use a UTF-8 brief under 8 KiB." if file.size > 8192
        @brief = File.read(file.path, encoding: "UTF-8")
        raise Rea::Error, "Use a UTF-8 text file." unless brief.valid_encoding? && !brief.include?("\0")
        @signals << "Written brief"
      end
      @fields = @fields.grep(String).reject(&:blank?).first(16).map { |field| field.first(60) }
      @signals << "Tabular fields" if @fields.any? && !@signals.include?("Text editor")
      @signals.uniq!
      yield record if block_given?
    end

    def text
      [title, brief, *signals].compact.join(" ")
    end

    private

    def observe(path, data)
      extension = File.extname(path).downcase
      return unless %w[.html .htm .csv .json .js .mjs .cjs].include?(extension)
      if extension == ".csv"
        # Parse one bounded physical header line. Ignore the encoding of all following rows.
        data = data.byteslice(0, 65_537).each_line.first.to_s
        raise Rea::Error, "Keep the CSV header under 64 KiB." if data.bytesize > 65_536
      end
      return if data.bytesize > 2.megabytes
      text = data.dup.force_encoding("UTF-8")
      return unless text.valid_encoding?
      case extension
      when ".html", ".htm"
        require "nokogiri"
        page = Nokogiri::HTML5.parse(text)
        @title ||= page.at_css("title, h1")&.text&.squish&.first(60)&.presence
        controls = page.css("input, textarea, select").reject { |tag| %w[hidden submit button password].include?(tag["type"]) }
        labels = page.css("label[for]").to_h { |tag| [tag["for"], tag.text.strip] }
        if @fields.empty?
          @fields = controls.filter_map do |tag|
            labels[tag["id"]].presence || tag["aria-label"].presence || tag.ancestors("label").first&.text&.squish&.presence ||
              tag["placeholder"].presence || tag["name"]
          end.uniq
        end
        @signals << "Text editor" if controls.one? && controls.first.name == "textarea"
        @signals << "Checklist" if page.at_css('input[type="checkbox"]') && page.at_css("ul, ol")
        @signals << "Form controls" if controls.any?
      when ".csv"
        @fields = CSV.new(text.delete_prefix("\uFEFF"), max_field_size: 1024).shift || [] if @fields.empty?
      when ".js", ".mjs", ".cjs"
        # A literal header followed by a row map is a useful hint in small CSV writers.
        return unless @fields.empty? && text.match?(/csv/i)
        header = text[/\[\s*["']([\w -]+(?:,[\w -]+){1,15})["'],\s*\.\.\.\w+\.map\(/, 1]
        if header
          @fields = header.split(",")
          @signals << "CSV header in script"
        end
      when ".json"
        return if File.basename(path) == "package.json" || @fields.any?
        data = JSON.parse(text)
        @fields = data.first.keys if data.is_a?(Array) && data.first.is_a?(Hash)
      end
    rescue JSON::ParserError, CSV::MalformedCSVError, ArgumentError
      @signals << "Could not read structure of #{File.basename(path)}"
    end
  end
end
