# frozen_string_literal: true

require "base64"
require "set"

module Rea
  module Guidance
    extend self

    NAMES = %w[guided_workflows search_guidance read_guidance_section].freeze
    DESCRIPTIONS = {
      "search_guidance" => "Search selected REA 7.1.0 documentation stored locally. Check the local tool list for availability.",
      "read_guidance_section" => "Read a complete upstream section from the local documentation subset using its search_guidance locator."
    }.freeze
    # Source identity for REA 7.1.0 locators and cursors. The local index includes
    # only complete, unchanged sections of that release. See guidance/README.md.
    BUNDLE = "ef44c13c4816cb121159cef5546e707846154b1c90c1cb055f65908042d63f61"
    SOURCE = { "source" => "installed_rea_guidance", "content_kind" => "documentation" }.freeze
    PACKAGE = { "package" => "rea-agents@7.1.0", "bundle_sha256" => BUNDLE }.freeze
    GUIDES = %w[SKILL.md references/connection-and-recovery.md references/native-and-artifacts.md
      references/vb6-native-ocx.md references/javascript-applications.md references/android-applications.md
      references/runtime-observation.md references/evidence-workflows.md references/environments.md
      references/desktop-build.md].freeze
    GENERIC = %w[a about an and are as at be been by can could did do does for from how i in is it my of on or
      should so that the their there they this to was we were what when where which who why will with would you your].freeze
    LOCATOR = "rea-guide-v1."
    CURSOR = "rea-guidance-page-v1."
    Section = Data.define(:guide, :ordinal, :heading, :content, :own, :words, :terms, :length, :locator, :descendants)
    Match = Data.define(:section, :focused, :matched, :own)

    def call(name, args)
      raise Error, "Expected a guidance request." unless args.is_a?(Hash)
      case name
      when "guided_workflows" then workflows(args)
      when "search_guidance" then SOURCE.merge(search(args))
      when "read_guidance_section" then SOURCE.merge(read(args))
      else raise Error, "Unknown guidance operation."
      end
    rescue SystemCallError
      SOURCE.merge("status" => "bundle_unavailable",
        "message" => "Installed REA guidance is missing or unreadable; no complete bundle could be indexed.")
    end

    private

    def workflows(args)
      require_relative "prompts"
      if args == { "action" => "list" }
        entries = Prompts::CONTRACTS.map do |contract|
          arguments = contract[:arguments].map do |key, (required, description)|
            { "name" => key.to_s, "description" => description, "required" => required }
          end
          { "workflow_id" => contract[:name], "description" => contract[:description], "arguments" => arguments }
        end
        return { "action" => "list", "workflows" => entries }
      end
      unless args["action"] == "render" && (args.keys - %w[action workflow_id arguments]).empty?
        raise Error, "Choose list or render with a workflow_id and arguments."
      end
      contract = Prompts::CONTRACTS.find { |entry| entry[:name] == args["workflow_id"] }
      raise Error, "Unknown workflow_id. List available workflows first." unless contract
      values = args.fetch("arguments", {})
      fields = contract[:arguments].transform_keys(&:to_s)
      unless values.is_a?(Hash) && (values.keys - fields.keys).empty? && values.values.all? { |v| nonblank?(v) }
        raise Error, "The selected workflow does not accept the supplied arguments."
      end
      missing = fields.select { |_, (required, _)| required }.keys - values.keys
      raise Error, "Missing required arguments for #{contract[:name]}: #{missing.join(", ")}." if missing.any?
      { "action" => "render", "workflow_id" => contract[:name], "rendered_prompt" => Prompts.render(contract, values.transform_keys(&:to_sym)) }
    end

    def nonblank?(value)
      value.is_a?(String) && value.match?(/[^[:space:]\uFEFF]/)
    end

    def length(text)
      text.ascii_only? ? text.length : text.encode("UTF-16LE").bytesize / 2
    end

    def words(text)
      text.downcase.scan(/[\p{L}\p{N}]+/).uniq
    end

    def token(prefix, **fields)
      prefix + Base64.urlsafe_encode64(JSON.generate(v: 1, bundle: BUNDLE, **fields), padding: false)
    end

    def decode(text, prefix)
      if text.is_a?(String) && text.start_with?(prefix) && length(text) <= 4096
        parsed = JSON.parse(Base64.urlsafe_decode64(text.delete_prefix(prefix)))
        return parsed if parsed.is_a?(Hash) && parsed["v"] == 1 && digest?(parsed["bundle"])
      end
      raise Error, "Invalid guidance token."
    rescue JSON::ParserError, ArgumentError
      raise Error, "Invalid guidance token."
    end

    def digest?(value)
      value.is_a?(String) && Evidence::SHA.match?(value)
    end

    def sections
      @sections ||= GUIDES.flat_map { |guide| index(guide) }.freeze
    end

    # These pinned files use ATX headings with no heading-like lines in code
    # fences. Build children first so a parent includes all its descendants.
    def index(guide)
      text = File.read(File.join(__dir__, "guidance", guide), encoding: "UTF-8").gsub("\r\n", "\n")
      parts = text.split(/(?=^\#{1,6} )/).drop_while { |part| !part.start_with?("#") }
      levels = parts.map { |part| part.index(" ") }
      entries = Array.new(parts.size)
      (parts.size - 1).downto(0) do |i|
        last = i + 1
        last += 1 while last < parts.size && levels[last] > levels[i]
        content = parts[i...last].join.strip.freeze
        next if content.include?("<!-- omitted -->")
        heading = parts[i][/\A\#{1,6} (.+)$/, 1].freeze
        own = parts[i].strip
        locator = token(LOCATOR, guide: guide, ordinal: i, section: Digest::SHA256.hexdigest(content)).freeze
        entries[i] = Section.new(guide, i, heading, content, own, words(own).to_set, words(content).to_set,
          length(content), locator, entries[(i + 1)...last])
      end
      entries.compact
    end

    def read(args)
      raise Error, "Provide a guidance locator." unless args.keys == ["locator"]
      id = decode(args["locator"], LOCATOR)
      unless GUIDES.include?(id["guide"]) && id["ordinal"].is_a?(Integer) && digest?(id["section"])
        raise Error, "Malformed or unsupported guidance locator."
      end
      if id["bundle"] != BUNDLE
        return { "status" => "stale_locator",
          "message" => "The installed guidance changed since this locator was issued. Search again for a current locator." }
      end
      section = sections.find { |s| s.guide == id["guide"] && s.ordinal == id["ordinal"] }
      unless section && Digest::SHA256.hexdigest(section.content) == id["section"]
        return { "status" => "stale_locator", "message" => "The selected section is no longer present in the installed guidance. Search again." }
      end
      PACKAGE.merge("status" => "section", "guide" => section.guide, "heading" => section.heading,
        "locator" => args["locator"], "content" => section.content)
    end

    def search(args)
      query, limit = args["query"], args.fetch("limit", 8)
      unless (args.keys - %w[query limit cursor]).empty? && nonblank?(query) && length(query) <= 2048 &&
          limit.is_a?(Integer) && limit.between?(1, 20)
        raise Error, "Provide a nonblank guidance query up to 2048 characters and a limit from 1 to 20."
      end
      digest = Digest::SHA256.hexdigest(query)
      offset = 0
      if args.key?("cursor")
        cursor = decode(args["cursor"], CURSOR)
        offset = cursor["offset"]
        raise Error, "Invalid guidance continuation token." unless offset.is_a?(Integer) && offset.positive? && digest?(cursor["query"])
        raise Error, "The continuation token belongs to a different query." unless cursor["query"] == digest
        if cursor["bundle"] != BUNDLE
          return { "status" => "stale_continuation",
            "message" => "The installed guidance changed since this search page was issued. Restart the search to continue with current content." }
        end
      end
      terms = words(query)
      specific = terms - GENERIC
      ranked = specific.empty? ? [] : rank(terms, specific)
      if ranked.empty?
        return { "status" => "no_matches", "query" => query, "total_matches" => 0,
          "message" => "No bundled guidance sections matched this query. This does not indicate whether an analysis capability is available." }
      end
      raise Error, "The continuation token does not select a remaining result page." if offset >= ranked.size
      page = ranked.slice(offset, limit).map { |match| present(match, specific) }
      following = offset + page.size
      more = following < ranked.size
      result = PACKAGE.merge("status" => "matches", "query" => query, "matches" => page,
        "total_matches" => ranked.size, "offset" => offset, "limit" => limit, "has_more" => more)
      result["next_cursor"] = token(CURSOR, query: digest, offset: following) if more
      result
    end

    def rank(terms, specific)
      sections.filter_map do |section|
        next unless specific.all?(section.terms)
        own = terms.select { |word| section.words.include?(word) }
        focused = specific.all?(section.words)
        next if !focused && section.descendants.any? { |child| specific.all?(child.terms) }
        matched = focused ? own : terms.select { |word| section.terms.include?(word) }
        Match.new(section, focused, matched, own)
      end.sort_by do |match|
        section = match.section
        score = match.matched.size + 2 * (match.matched & words(section.heading)).size
        [match.focused ? 0 : 1, -score, section.length, section.guide, section.ordinal]
      end
    end

    def present(match, specific)
      section = match.section
      result = { "guide" => section.guide, "heading" => section.heading, "locator" => section.locator,
        "match_scope" => match.focused ? "section" : "subsections", "matched_terms" => match.matched,
        "context" => context(match.focused ? section.own : section.content, match.matched), "content_length" => section.length }
      terms = match.matched.join(", ")
      if match.focused
        result["relevance"] = "Matched #{terms} in this section's own text."
      else
        result["relevance"] = "Matched #{terms} only across different subsections; no single subsection contains every term."
        result["own_text_terms"] = match.own
        remaining = specific - match.own
        pointers = []
        while remaining.any?
          child = section.descendants.max_by { |s| remaining.count { |word| s.words.include?(word) } }
          hits = match.matched.select { |word| child.words.include?(word) }
          pointers << { "heading" => child.heading, "locator" => child.locator, "matched_terms" => hits }
          remaining -= hits
        end
        result["subsections"] = pointers.first(8)
        result["omitted_subsections"] = pointers.size - 8 if pointers.size > 8
      end
      result
    end

    def context(content, terms)
      lines = content.split("\n")
      best, score = 2, 0
      (1...lines.size).each do |i|
        hits = (words(lines[i]) & terms).size
        best, score = i, hits if hits > score
      end
      [lines.first, *lines[[1, best - 1].max..best + 1]].join(" ").gsub(/[[:space:]\uFEFF]+/, " ")[0, 500]
    end
  end
end
