require "open3"

class Rebuild
  class Planner
    BEHAVIORS = {
      "timer" => /\b(timer|pomodoro|countdown|focus clock)\b/i,
      "tasks" => /\b(to[ -]?dos?|checklist|task[s]?|shopping list|grocery list)\b/i,
      "counter" => /\b(tally|counter|clicker)\b/i,
      "notes" => /\b(notepad|notes?|text editor|scratchpad|word count)\b/i
    }.freeze
    TITLES = { "notes" => "Notes", "tasks" => "Checklist", "timer" => "Focus timer",
               "counter" => "Counter", "records" => "Collection" }.freeze

    def initialize(goal, source)
      @goal = goal
      @source = source
    end

    def call
      prompt = [@goal, @source.brief].compact.join(" ").strip
      kind = detect(prompt) unless prompt.match?(/\b(?:log|inventory|tracker|directory|catalog|table)\b/i)
      labels = named_fields(prompt)
      kind ||= "tasks" if @source.signals.include?("Checklist")
      if labels.any? || (!kind && @source.fields.any? && !@source.signals.include?("Text editor"))
        kind = "records"
      end
      if !kind && !prompt.empty? && !@source.signals.include?("Text editor")
        plan = interpret(prompt)
        kind = plan["kind"] if TITLES.key?(plan["kind"])
        if kind == "records"
          labels = Array(plan["fields"])
        end
        @generated_title = plan["title"] if kind
      end
      kind ||= detect(@source.text)
      kind ||= "records" if prompt.match?(/\b(log|catalog|collection|tracker|directory|inventory|database|form|journal|spreadsheet)\b/i)
      return unless kind
      labels = @source.fields if labels.empty?
      labels = labels.grep(String).map { |f| f.squish.first(60) }.reject(&:empty?).uniq.first(16)
      labels = %w[Name Details] if labels.empty?
      title = prompt[/\b(?:titled|called|named)\s+["“]([^"”]+)["”]/i, 1] || @source.title || @generated_title || TITLES.fetch(kind)
      plan = {
        "kind" => kind, "title" => title.squish.first(60).presence || TITLES.fetch(kind),
        "dark" => prompt.match?(/\b(dark|night)\b/i),
        "color" => prompt[/\b(blue|green|purple|orange|pink|red|teal)\b/i]&.downcase || "green"
      }
      plan["fields"] = labels if kind == "records"
      plan["seconds"] = duration(prompt) if kind == "timer"
      if kind == "counter"
        plan["start"] = prompt[/\bstart(?:ing)? (?:at|from) (\d{1,6})/i, 1].to_i
        plan["step"] = [1, prompt[/\b(?:step(?: of)?|by) (\d{1,4})/i, 1].to_i].max
      end
      plan
    end

    private

    def detect(text)
      BEHAVIORS.find { |_, pattern| pattern.match?(text) }&.first
    end

    def named_fields(text)
      list = text.gsub(/["“][^"”]*["”]/, "")[/\b(?:fields|columns)\s*(?:for|of|are|:)?\s+([^.;\n]+)/i, 1]
      return [] unless list
      list.split(/,\s*(?:and\s+)?|\s+and\s+/i).map { |field| field.strip.titleize }
    end

    def duration(text)
      match = text.match(/\b(\d{1,4})[ -]?(seconds?|secs?|minutes?|mins?|hours?|hrs?)\b/i)
      return 1500 unless match
      scale = { "h" => 3600, "m" => 60, "s" => 1 }.fetch(match[2].downcase.first)
      (match[1].to_i * scale).clamp(1, 86_400)
    end

    def interpret(prompt)
      return {} unless RUBY_PLATFORM.include?("darwin") && !Rails.env.test? && ENV["RAILIT_MODEL"] != "off"
      return {} unless File.executable?("/usr/bin/swift")
      Open3.popen2("/usr/bin/swift", Rails.root.join("script/plan.swift").to_s, err: File::NULL) do |input, output, wait|
        input.write(prompt.first(2000))
        input.close
        unless wait.join(18)
          Process.kill("KILL", wait.pid) rescue nil
          return {}
        end
        return {} unless wait.value.success?
        return JSON.parse(output.read)
      end
    rescue SystemCallError, JSON::ParserError
      {}
    end
  end
end
