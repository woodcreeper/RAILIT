module Rea
  # The registry contains only limits enforced by this Ruby runtime.
  class Settings
    ARCHIVE_OPERATIONS = %w[analyze inspect_artifact inventory_artifact extract_artifact
      analyze_javascript_application compare_artifacts].freeze
    DEFINITIONS = {
      "artifact.member_count" => [10_000, 1, 100_000, "count", "rea-artifact-graph", "REA_ARTIFACT_MEMBER_COUNT",
        ARCHIVE_OPERATIONS + %w[open_binary]],
      "asar.max_header_bytes" => [16 << 20, 1, 128 << 20, "bytes", "rea-artifact-graph", "REA_ASAR_MAX_HEADER_BYTES",
        ARCHIVE_OPERATIONS],
      "regex.matching_deadline_ms" => [5_000, 1, 60_000, "ms", "regex", "REA_REGEX_MATCHING_DEADLINE_MS",
        %w[search_strings search_procedures]],
      "delivery.agent_result_budget_bytes" => [32_768, 4096, 10 << 20, "bytes", "rea-delivery", "REA_AGENT_RESULT_BUDGET_BYTES", nil]
    }.freeze
    KEY = { type: "string", enum: DEFINITIONS.keys }.freeze
    CHANGE = { type: "object", additionalProperties: false, required: %w[setting action],
      properties: { setting: KEY, action: { type: "string", enum: %w[set reset] }, value: { type: "integer" } } }.freeze
    TOOLS = {
      "inspect_analysis_settings" => ["Read the active Ruby runtime limits and revision.",
        { settings: { type: "array", items: KEY }, operation: { type: "string" }, provider: { type: "string" } }, []],
      "update_analysis_settings" => ["Atomically set or reset limits for subsequent operations in this session.",
        { changes: { type: "array", items: CHANGE, minItems: 1, maxItems: DEFINITIONS.size },
          expected_revision: { type: "integer", minimum: 0 } }, %w[changes]]
    }.freeze

    def initialize
      @revision = 0
      @overrides = {}
      @configured = []
      @launch = DEFINITIONS.to_h do |id, (default, _, _, _, _, variable, _)|
        raw = ENV[variable]
        @configured << id if raw
        [id, raw ? validate(id, Integer(raw, 10, exception: false)) : default]
      end
    end

    def [](id)
      @overrides.fetch(id) { @launch.fetch(id) }
    end

    def snapshot(args = {})
      ids = args.fetch("settings", DEFINITIONS.keys)
      raise Error, "Unknown runtime setting." unless ids.is_a?(Array) && (ids - DEFINITIONS.keys).empty?
      if args["operation"] && !Session::TOOLS.key?(args["operation"])
        raise Error, "Unknown operation."
      end
      settings = DEFINITIONS.filter_map do |id, (default, min, max, unit, provider, env, operations)|
        next unless ids.include?(id)
        next if args["provider"] && provider != args["provider"]
        operations ||= Session::TOOLS.filter_map do |name, (_, props, _)|
          name if !Target::TOOLS.key?(name) && props.dig(:detail, :enum)&.sort == %w[complete summary]
        end
        next if args["operation"] && !operations.include?(args["operation"])
        source = @overrides.key?(id) ? "runtime" : @configured.include?(id) ? "environment" : "default"
        { "setting" => id, "value" => self[id], "launch_value" => @launch[id], "default_value" => default,
          "source" => source, "unit" => unit, "minimum" => min, "maximum" => max, "applies_at" => "next_operation",
          "update_mode" => "runtime", "pending_restart" => false, "provider" => provider, "operations" => operations,
          "environment" => env, "agent_editable" => true }
      end
      { "revision" => @revision, "scope" => "rea-runtime", "active_values" => { "status" => "not_observed" }, "settings" => settings }
    end

    def update(args)
      raise Error, "Settings revision conflict." unless args.fetch("expected_revision", @revision) == @revision
      changes = args["changes"]
      raise Error, "Supply a list of changes." unless changes.is_a?(Array) && changes.any?
      updated = @overrides.dup
      ids = []
      changes.each do |item|
        raise Error, "Expected a setting change." unless item.is_a?(Hash)
        change = item.transform_keys(&:to_s)
        raise Error, "Unrecognized setting field." unless (change.keys - %w[setting action value]).empty?
        id = change["setting"]
        raise Error, "Unknown or repeated setting." unless DEFINITIONS.key?(id) && !ids.include?(id)
        ids << id
        case change["action"]
        when "set" then updated[id] = validate(id, change["value"])
        when "reset"
          raise Error, "Omit value when resetting." if change.key?("value")
          updated.delete(id)
        else raise Error, "Use set or reset."
        end
      end
      delta = ids.map { |id| { "setting" => id, "old_value" => self[id], "new_value" => updated.fetch(id, @launch[id]) } }
      changed = @overrides != updated
      @revision += 1 if changed
      @overrides = updated
      snapshot("settings" => ids).merge("changed" => changed, "changes" => delta,
        "active_work_changed" => false, "pending_restart" => false)
    end

    private

    def validate(id, value)
      _, min, max = DEFINITIONS.fetch(id)
      raise Error, "#{id} requires an integer in #{min}..#{max}." unless value.is_a?(Integer) && value.between?(min, max)
      value
    end
  end
end
