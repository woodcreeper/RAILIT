module Rea
  module Evidence
    extend self

    FIELDS = %w[subject provider analysis_profile predicate_type operation parameters raw_result
                normalized_result confidence authority environment limitations relationship_coverage
                locations evidence_links].freeze
    PROVIDER = { "id" => "rea-rails", "name" => "REA for Rails", "version" => VERSION }.freeze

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
        "evidence_format" => 2, "subject" => subject, "provider" => PROVIDER,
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
          record["subject"].is_a?(Hash) && record.dig("subject", "identity").is_a?(Hash) &&
          record["provider"].is_a?(Hash) && record["operation"].is_a?(String) &&
          record["evidence_links"].is_a?(Array) && record["evidence_links"].all? { |v| v.is_a?(String) && /\Aev_[0-9a-f]{64}\z/.match?(v) } &&
          record["limitations"].is_a?(Array) && record["limitations"].all?(String) && record["evidence_id"] == id(record)
        raise Error, "Invalid REA v2 evidence or mismatched content digest."
      end
      record
    end

    def bundle(records)
      rows = records.uniq { |r| r["evidence_id"] }.sort_by { |r| r["evidence_id"] }
      files = rows.filter_map do |row|
        identity = row.dig("subject", "identity")
        next unless identity["kind"] == "file"
        { "digest" => identity.slice("sha256") }.merge(identity.slice("format", "architecture"))
      end
      {
        "evidence_format" => 2, "artifacts" => sorted_unique(files),
        "providers" => sorted_unique(rows.map { |r| r["provider"] }),
        "environments" => sorted_unique(rows.filter_map { |r| r["environment"] }),
        "scenarios" => rows.filter_map { |r| r.slice("evidence_id", "operation", "authority") if r["authority"] == "controlled-replay" },
        "captures" => rows.filter_map { |r| r.slice("evidence_id", "predicate_type") if r["predicate_type"] == "rea.process-capture" },
        "unknowns" => [], "records" => rows
      }
    end

    def sorted_unique(rows)
      rows.uniq.sort_by { |row| JSON.generate(row) }
    end

    def records(document)
      return [verify!(document)] unless document.is_a?(Hash) && document["records"].is_a?(Array)
      rows = document["records"].map { |row| verify!(row) }
      raise Error, "Bundles with Unknown revisions are unsupported." unless document["unknowns"] == []
      raise Error, "Bundle manifest does not match the evidence." unless bundle(rows) == document
      rows
    end
  end
end
