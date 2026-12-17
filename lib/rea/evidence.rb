module Rea
  module Evidence
    extend self

    FIELDS = %w[subject provider analysis_profile predicate_type operation parameters raw_result
                normalized_result confidence authority environment limitations relationship_coverage
                locations evidence_links].freeze
    PROVIDER = { "id" => "rea-rails", "name" => "REA for Rails", "version" => VERSION }.freeze
    CONFIDENCE = %w[inferred derived observed].freeze
    AUTHORITY = %w[shipped-artifact controlled-replay historical-reference external-service analyst-inference].freeze
    ID = /\Aev_[0-9a-f]{64}\z/
    SHA = /\A[0-9a-f]{64}\z/
    ENVELOPE = (FIELDS + %w[evidence_id evidence_format caller_input_path caller_input_paths provider_selection]).freeze

    class Records < Array
      attr_reader :unknowns

      def initialize(rows, unknowns = [])
        super(rows)
        @unknowns = unknowns
      end
    end

    def digest(value)
      Digest::SHA256.hexdigest(JSON.generate(value, rfc8785: true))
    end

    def id(record)
      semantic = record.slice(*FIELDS)
      semantic["subject"] = record.dig("subject", "identity")
      "ev_#{digest(semantic)}"
    end

    def subject(path, sha, format, architecture = nil)
      identity = if format == "directory"
        { "kind" => "directory", "algorithm" => "rea-directory-tree", "version" => 1, "sha256" => sha }
      else
        { "kind" => "file", "sha256" => sha, "selection" => nil, "format" => format, "architecture" => architecture }
      end
      { "identity" => identity, "name" => File.basename(path), "local_path" => path }
    end

    def create(subject, operation, result, parameters: {}, limitations: [], links: [], **overrides)
      record = {
        "evidence_id" => nil, "evidence_format" => 2, "subject" => subject, "provider" => PROVIDER,
        "analysis_profile" => nil, "predicate_type" => "rea.analysis", "operation" => operation,
        "parameters" => parameters, "raw_result" => nil, "normalized_result" => result,
        "confidence" => "derived", "authority" => "shipped-artifact", "environment" => nil,
        "limitations" => limitations, "relationship_coverage" => nil, "locations" => [], "evidence_links" => links
      }.merge(overrides.transform_keys(&:to_s))
      record["evidence_id"] = id(record)
      record
    end

    def verify!(record)
      unless record.is_a?(Hash) && record["evidence_format"] == 2 && (FIELDS - record.keys).empty? &&
          (record.keys - ENVELOPE).empty? && valid_subject?(record["subject"]) && valid_provider?(record) &&
          %w[operation predicate_type].all? { |k| record[k].is_a?(String) && !record[k].empty? } &&
          record["parameters"].is_a?(Hash) && record["locations"].is_a?(Array) &&
          CONFIDENCE.include?(record["confidence"]) && AUTHORITY.include?(record["authority"]) &&
          record["evidence_links"].is_a?(Array) && record["evidence_links"].all? { |v| v.is_a?(String) && ID.match?(v) } &&
          record["limitations"].is_a?(Array) && record["limitations"].all?(String) && record["evidence_id"] == id(record)
        raise Error, "Invalid REA v2 evidence or mismatched content digest."
      end
      record
    end

    def valid_subject?(subject)
      return false unless subject.is_a?(Hash) && subject.keys.sort == %w[identity local_path name]
      identity = subject["identity"]
      return false unless identity.is_a?(Hash)
      kind = identity["kind"]
      unless %w[file directory].include?(kind)
        return %w[unknown process session url].include?(kind) && subject["local_path"].nil? && subject["name"].nil?
      end
      return false unless subject["name"].is_a?(String) && !subject["name"].empty? &&
        subject["local_path"].is_a?(String) && !subject["local_path"].include?("\0") &&
        identity["sha256"].is_a?(String) && SHA.match?(identity["sha256"])
      if kind == "directory"
        identity["algorithm"] == "rea-directory-tree" && identity["version"] == 1
      else
        identity["format"].is_a?(String) && !identity["format"].empty? && identity.key?("architecture") && identity.key?("selection")
      end
    end

    def valid_provider?(record)
      provider, profile = record.values_at("provider", "analysis_profile")
      return false unless provider.is_a?(Hash) && provider.keys.sort == %w[id name version] &&
        %w[id name].all? { |k| provider[k].is_a?(String) && !provider[k].empty? } &&
        (provider["version"].nil? || provider["version"].is_a?(String))
      profile.nil? || (profile.is_a?(Hash) && profile.keys.sort == %w[digest parameters provider] &&
        profile["provider"] == provider && profile["parameters"].is_a?(Hash) &&
        profile["digest"] == digest(profile.except("digest")))
    end

    def bundle(records, unknowns = nil)
      unknowns ||= records.respond_to?(:unknowns) ? records.unknowns : []
      rows = records.uniq { |r| r["evidence_id"] }.sort_by { |r| r["evidence_id"] }
      files = rows.filter_map do |row|
        identity = row.dig("subject", "identity")
        next unless identity["kind"] == "file"
        { "digest" => identity.slice("sha256") }.merge(identity.slice("format", "architecture"))
      end
      {
        "evidence_format" => 2, "artifacts" => sorted_unique(files),
        "providers" => sorted_unique(rows.map { |r| r["provider"].slice("id", "name", "version") }),
        "environments" => sorted_unique(rows.filter_map { |r| r["environment"] }),
        "scenarios" => rows.filter_map { |r| r.slice("evidence_id", "operation", "authority") if r["authority"] == "controlled-replay" },
        "captures" => rows.filter_map { |r| r.slice("evidence_id", "predicate_type") if r["predicate_type"] == "rea.process-capture" },
        "unknowns" => unknowns.sort_by { |r| r.values_at("unknown_id", "revision") }, "records" => rows
      }
    end

    def sorted_unique(rows)
      rows.uniq.sort_by { |row| JSON.generate(row) }
    end

    def records(document)
      return Records.new([verify!(document)]) unless document.is_a?(Hash) && document["records"].is_a?(Array)
      raise Error, "Expected an array of question revisions." unless document["unknowns"].is_a?(Array)
      rows = Records.new(document["records"].map { |row| verify!(row) }, document["unknowns"])
      Unknowns.verify!(rows.unknowns, rows)
      raise Error, "Bundle manifest does not match the evidence." unless bundle(rows) == document
      rows
    end

    def merge_unknowns(current, incoming, rows)
      return current if incoming.empty?
      merged = (current | incoming).sort_by { |r| r.values_at("unknown_id", "revision") }
      Unknowns.verify!(merged, rows)
      merged
    end
  end
end

require_relative "unknowns"
