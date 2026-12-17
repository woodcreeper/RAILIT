module Rea
  module Unknowns
    extend self

    def object(fields, required = fields.keys.map(&:to_s))
      { type: "object", properties: fields, required: required, additionalProperties: false }
    end

    def nullable(schema)
      { anyOf: [schema, { type: "null" }] }
    end

    TEXT = { type: "string", minLength: 1, pattern: "\\S" }.freeze
    SHA = { type: "string", pattern: "^[a-f0-9]{64}$" }.freeze
    ID = { type: "string", pattern: "^unk_[a-f0-9]{64}$" }.freeze
    RECORD = { type: "string", pattern: "^ev_[a-f0-9]{64}$" }.freeze
    IDS = { type: "array", items: RECORD, uniqueItems: true }.freeze
    POSITIVE = { type: "integer", minimum: 1, maximum: 2**53 - 1 }.freeze
    SCOPE = object(comparison_evidence_id: RECORD,
      dimensions: { type: "array", minItems: 1, uniqueItems: true,
        items: { enum: %w[overall identity pseudocode assembly comments calls references strings_names cfg] } })
    RESOLUTION = nullable(object(disposition: { enum: %w[verified withdrawn out-of-scope] }, rationale: TEXT, evidence_ids: IDS))
    STATUS = { enum: %w[open investigating blocked contradicted resolved] }.freeze
    DETAILS = {
      severity: { enum: %w[low medium high critical] },
      supporting_evidence_ids: IDS, contradicting_evidence_ids: IDS,
      required_confidence: { enum: Evidence::CONFIDENCE },
      required_authority: nullable({ enum: Evidence::AUTHORITY }),
      required_environment: nullable(object(id: nullable(TEXT), platform: nullable(TEXT), architecture: nullable(TEXT),
        isolation: nullable({ enum: %w[none process container virtual-machine] }))),
      recommended_probes: { type: "array", items: object(operation: TEXT, rationale: TEXT) },
      relationships: { type: "array", uniqueItems: true,
        items: object(type: { enum: %w[depends-on related-to contradicts] }, unknown_id: ID) }
    }.freeze
    CREATE = DETAILS.merge(question: TEXT, domain: TEXT, comparison_conclusion_scope: SCOPE)
    UPDATE = DETAILS.merge(unknown_id: ID, status: STATUS, expected_revision: POSITIVE, resolution: RESOLUTION)
    REVISION = CREATE.merge(unknown_id: ID, status: STATUS, revision: POSITIVE, revision_digest: SHA,
      previous_revision_digest: nullable(SHA), scope_digest: nullable(SHA), resolution: RESOLUTION,
      mutation_evidence_ids: IDS.merge(minItems: 1))
    TOOLS = {
      "record_unknown" => ["Record a new open question with its evidence requirements.", CREATE, %w[domain severity question]],
      "update_unknown" => ["Append a revision to a question at expected_revision.", UPDATE, UPDATE.keys.map(&:to_s)],
      "list_unknowns" => ["Filter and page current questions by ID.", { status: STATUS, domain: TEXT, severity: DETAILS[:severity],
        offset: POSITIVE.merge(minimum: 0), limit: POSITIVE }, []],
      "verify_unknown_resolution" => ["Check an existing question's resolution and disposition.", { unknown_id: ID }, %w[unknown_id]]
    }.freeze
    PROVIDER = { "id" => "rea-unknown-registry", "name" => "REA residual unknown registry", "version" => "1" }.freeze
    SUBJECT = { "identity" => { "kind" => "unknown", "reason" => "not-observed" }, "name" => nil, "local_path" => nil }.freeze
    DEFAULTS = {
      "supporting_evidence_ids" => [], "contradicting_evidence_ids" => [], "recommended_probes" => [], "relationships" => [],
      "required_confidence" => "inferred", "required_authority" => nil, "required_environment" => nil
    }.freeze

    def call(operation, args, revisions, records, subject = nil)
      validate!(operation, args)
      heads = revisions.to_h { |r| [r["unknown_id"], r] }
      return list(heads, args) if operation == "list_unknowns"
      current = heads.fetch(args["unknown_id"]) { raise Error, "Unknown question ID." } if args.key?("unknown_id")
      if operation == "verify_unknown_resolution"
        return { "valid" => current["status"] == "resolved", "truthVerified" => current.dig("resolution", "disposition") == "verified",
                 "unknown" => current }
      end

      if current
        raise Error, "Question revision has changed." unless current["revision"] == args["expected_revision"]
        row = current.merge(args.except("expected_revision"), "revision" => current["revision"] + 1,
          "previous_revision_digest" => current["revision_digest"])
        result = { "action" => "update", "status" => args["status"] }
      else
        args = DEFAULTS.merge(args, "question" => args["question"].strip, "domain" => args["domain"].strip)
        scope = subject.dig("identity", "sha256") if subject&.dig("identity", "kind") == "file"
        row = args.merge("revision" => 1, "scope_digest" => scope, "previous_revision_digest" => nil, "resolution" => nil,
          "status" => args["contradicting_evidence_ids"].empty? ? "open" : "contradicted",
          "question" => normalized(args["question"]), "mutation_evidence_ids" => [])
        row["unknown_id"] = identity(row)
        raise Error, "This question already exists." if heads.key?(row["unknown_id"])
        result = args.slice("question", "required_authority", "required_confidence").merge("action" => "record")
      end

      mutation = Evidence.create(subject || SUBJECT, operation, result, parameters: args, provider: PROVIDER, authority: "analyst-inference",
        predicate_type: "rea.residual-unknown-mutation", links: references(row),
        limitations: ["Registry mutation evidence records analyst intent, not proof of the answer."])
      row["mutation_evidence_ids"] = (row["mutation_evidence_ids"] | [mutation["evidence_id"]]).sort
      %w[supporting_evidence_ids contradicting_evidence_ids].each { |field| row[field] = row[field].sort }
      row["relationships"] = row["relationships"].sort_by { |rel| rel.values_at("type", "unknown_id") }
      row["revision_digest"] = Evidence.digest(row.except("revision_digest"))
      heads[row["unknown_id"]] = row
      check_references!(row, heads, records, mutation["evidence_id"])
      check_dependencies!(heads) if row["relationships"].any?
      records[mutation["evidence_id"]] = mutation
      revisions << row
      row
    end

    def verify!(revisions, rows)
      return if revisions.empty?
      heads = {}
      index = rows.to_h { |r| [r["evidence_id"], r] }
      revisions.each do |row|
        validate!("revision", row)
        id = row["unknown_id"]
        previous = heads[id]
        unless id == identity(row) && row["revision"] == (previous ? previous["revision"] + 1 : 1) &&
            row["previous_revision_digest"] == previous&.fetch("revision_digest") &&
            row["revision_digest"] == Evidence.digest(row.except("revision_digest"))
          raise Error, "Question identity or revision history differs from its digest."
        end
        heads[id] = row
      end
      revisions.each { |row| check_references!(row, heads, index) }
      check_dependencies!(heads)
    end

    def record_once(question, revisions, records)
      id = identity(question.merge("scope_digest" => nil))
      call("record_unknown", question, revisions, records) unless revisions.any? { |row| row["unknown_id"] == id }
    end

    private

    def validate!(kind, value)
      require "json_schemer"
      @schemas ||= {}
      schema = @schemas[kind] ||= begin
        props, required = if kind == "revision"
          [REVISION, REVISION.except(:comparison_conclusion_scope).keys.map(&:to_s)]
        else
          TOOLS.fetch(kind).drop(1)
        end
        JSONSchemer.schema(object(props, required))
      end
      raise Error, "Invalid question fields for #{kind}." unless schema.valid?(value)
    end

    def normalized(question)
      question.gsub(/[[:space:]]+/, " ").strip
    end

    def identity(row)
      fields = row.slice("domain", "scope_digest", "comparison_conclusion_scope")
      "unk_#{Evidence.digest(fields.merge("question" => normalized(row["question"])))}"
    end

    def references(row)
      row["supporting_evidence_ids"] | row["contradicting_evidence_ids"] | (row.dig("resolution", "evidence_ids") || [])
    end

    def check_references!(row, heads, index, mutation = nil)
      support, contradict, scope, resolution = row.values_at("supporting_evidence_ids", "contradicting_evidence_ids",
        "comparison_conclusion_scope", "resolution")
      raise Error, "Contradictory evidence assignment." if support.intersect?(contradict) || (row["status"] == "contradicted" && contradict.empty?)
      if scope && !(row["domain"] == "function-comparison" && scope["dimensions"].sort == scope["dimensions"] &&
          (support | contradict).include?(scope["comparison_evidence_id"]))
        raise Error, "Comparison scope must identify supporting or contradicting evidence."
      end
      (references(row) | row["mutation_evidence_ids"]).each do |id|
        raise Error, "Missing evidence for question." unless id == mutation || index.key?(id)
      end
      row["relationships"].each do |rel|
        id = rel["unknown_id"]
        raise Error, "Invalid question relationship." unless heads.key?(id) && id != row["unknown_id"]
      end
      raise Error, "Only resolved questions have a resolution." unless (row["status"] == "resolved") == !resolution.nil?
      return unless resolution && resolution["disposition"] == "verified"
      ids = resolution["evidence_ids"] & support
      unless contradict.empty? && ids.any? { |id| qualifies?(index[id], row) }
        raise Error, "A verified answer needs qualifying supporting evidence and no contrary evidence."
      end
    end

    def qualifies?(record, row)
      return false unless record && record["predicate_type"] != "rea.residual-unknown-mutation"
      return false if row["required_authority"] && record["authority"] != row["required_authority"]
      return false if Evidence::CONFIDENCE.index(record["confidence"]) < Evidence::CONFIDENCE.index(row["required_confidence"])
      env = row["required_environment"]
      !env || (record["environment"] && env.compact.all? { |field, value| record["environment"][field] == value })
    end

    def check_dependencies!(heads)
      pending = Hash.new(0)
      children = Hash.new { |h, key| h[key] = [] }
      heads.each do |id, row|
        row["relationships"].each do |rel|
          next unless rel["type"] == "depends-on"
          pending[id] += 1
          children[rel["unknown_id"]] << id
        end
      end
      ready = heads.keys - pending.keys
      ready.each do |id|
        children[id].each { |child| ready << child if (pending[child] -= 1).zero? }
      end
      raise Error, "Cyclic question dependency." if ready.size != heads.size
    end

    def list(heads, args)
      filter = args.slice("status", "domain", "severity")
      rows = heads.sort.map(&:last).select { |r| filter.all? { |field, value| r[field] == value } }
      offset = args.fetch("offset", 0)
      items = rows.slice(offset, args.fetch("limit", rows.size)) || []
      following = offset + items.size
      { "items" => items, "total" => rows.size, "offset" => offset, "next_offset" => following < rows.size ? following : nil }
    end
  end
end
