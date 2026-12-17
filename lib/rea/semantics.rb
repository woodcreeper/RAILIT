module Rea
  # Traverse recorded relations only. Native projections have a narrow, explicit scope.
  class Semantics
    OWNERSHIP = %w[acquires aggregates awaits chains connects-stdio creates-promise detaches-task
                   owns releases returns-task spawns].freeze
    DIRECTIONS = %w[forward-influence backward-provenance callers ownership].freeze
    SELECTORS = { "semantic-node" => "node_id", "application-node" => "node_id",
      "function" => "fingerprint_sha256", "literal" => "value", "property" => "name",
      "endpoint" => "value", "event" => "name", "boundary-field" => "field" }.freeze

    def initialize(record)
      raise Error, "Choose JavaScript application evidence." unless record["operation"] == "analyze_javascript_application"
      @record = record
      result = record.fetch("normalized_result")
      @graph = result["semantic_graph"] || project(result)
      nodes, @edges = @graph.values_at("nodes", "relations")
      unless nodes.is_a?(Array) && nodes.size <= 100_000 && @edges.is_a?(Array) && @edges.size <= 250_000
        raise Error, "Expected up to 100,000 nodes and 250,000 relations."
      end
      @nodes = nodes.to_h { |node| [node.fetch("node_id"), node] }
      raise Error, "Duplicate semantic node IDs." unless nodes.size == @nodes.size
    end

    def trace(query)
      raise Error, "Expected a semantic query." unless query.is_a?(Hash)
      query = { "include_ambiguous_dynamic_edges" => false, "expected" => nil }.merge(query)
      seed, direction, allowed, candidates, expected = query.values_at("seed", "direction", "allowed_relations", "include_ambiguous_dynamic_edges", "expected")
      unless (query.keys - %w[seed direction allowed_relations include_ambiguous_dynamic_edges expected]).empty? &&
          DIRECTIONS.include?(direction) && [true, false].include?(candidates) && seed.is_a?(Hash) &&
          (key = SELECTORS[seed["kind"]]) && seed.keys.sort == ["kind", key].sort
        raise Error, "Choose a supported seed and direction."
      end
      if allowed
        query["allowed_relations"] = names(allowed)
        allowed = allowed.to_set
      end
      if expected
        raise Error, "Choose a source or sink." unless expected.is_a?(Hash) && %w[source sink].include?(expected["role"])
        query["expected"] = expected.merge("classes" => names(expected["classes"]))
      end
      seeds = matching(seed["kind"], seed[key])
      adjacent = Hash.new { |index, id| index[id] = [] }
      @edges.each do |edge|
        from, to, verb = edge.values_at("source_node_id", "target_node_id", "relation")
        raise Error, "Dangling semantic relation." unless @nodes.key?(from) && @nodes.key?(to)
        next if allowed && !allowed.include?(verb)
        next if edge["resolution"] == "candidate" && !candidates
        next if direction == "callers" && verb != "calls"
        next if direction == "ownership" && !OWNERSHIP.include?(verb)
        adjacent[from] << [to, edge] if %w[forward-influence ownership].include?(direction)
        adjacent[to] << [from, edge] unless direction == "forward-influence"
      end
      queue = seeds.dup
      seen = seeds.to_set
      relations = {}
      queue.each do |id|
        adjacent[id].each do |target, edge|
          relations[edge.fetch("relation_id")] = edge
          queue << target if seen.add?(target)
        end
      end
      nodes = queue.sort.map { |id| @nodes.fetch(id) }
      edges = relations.values.sort_by { |edge| edge["relation_id"] }
      matches = []
      if expected
        classes = query["expected"]["classes"].to_set
        side = expected["role"] == "source" ? "source_node_id" : "target_node_id"
        matches = edges.map { |edge| edge[side] }.uniq.select { |id| classes.include?(@nodes[id]["kind"]) }.sort
      end
      unknowns = @graph.fetch("unknowns", []).select { |u| !u["node_id"] || seen.include?(u["node_id"]) }
      contexts = (nodes + edges + unknowns).flat_map { |row| row.fetch("evidence", []) }.filter_map { |ref| ref["context_id"] }.to_set
      limits = @graph.fetch("limitations", []) + ["Only recorded static edges were traversed. Runtime behavior remains unverified."]
      query_id = "jsrq_#{Evidence.digest(query.merge("source_graph_id" => @graph.fetch("graph_id")))}"
      summary = { "total_seed_matches" => seeds.size, "traversed_nodes" => nodes.size, "traversed_relations" => edges.size,
        "traversed_functions" => nodes.filter_map { |n| n["kind"] == "function" ? n["node_id"] : n["function_node_id"] }.uniq.size,
        "traversed_modules" => nodes.filter_map { |n| n.dig("identity", "module_path") }.uniq.size, "relevant_unknowns" => unknowns.size }
      status = seeds.empty? ? "no-match" : seeds.size > 1 ? "ambiguous" : "partial"
      report = { "query_id" => query_id, "source_graph_id" => @graph["graph_id"], "seed" => seed, "direction" => direction,
        "status" => status, "seed_node_ids" => seeds, "nodes" => nodes, "relations" => edges, "unknowns" => unknowns,
        "evidence_contexts" => @graph.fetch("evidence_contexts", []).select { |c| contexts.include?(c["context_id"]) },
        "expected_match_node_ids" => matches, "summary" => summary, "coverage" => { "status" => "partial" }, "limitations" => limits }
      Evidence.create(@record["subject"], "trace_javascript_semantics", report, parameters: { "query" => query },
        links: [@record["evidence_id"]], limitations: limits)
    end

    private

    def names(values)
      raise Error, "Choose a nonempty list of names." unless values.is_a?(Array) && !values.empty? && values.all?(String)
      values.uniq.sort
    end

    def matching(kind, value)
      if kind == "function"
        ids = @graph.fetch("fingerprints", []).filter_map { |f| f["function_node_id"] if f["fingerprint_sha256"] == value }.to_set
      end
      @nodes.filter_map do |id, node|
        type, props = node.values_at("kind", "properties")
        found = case kind
        when "semantic-node" then id == value
        when "application-node" then node.fetch("application_node_ids", []).include?(value)
        when "function" then ids.include?(id)
        when "literal"
          (type == "literal" && props["value"] == value) ||
            (type == "expression" && props.key?("literal_argument_value") && props["literal_argument_value"] == value) ||
            (type == "call-site" && Array(props["arguments"]).any? { |item| item.is_a?(Hash) && item.key?("value") && item["value"] == value })
        when "property" then type == "property-slot" && props["name"] == value
        when "endpoint" then %w[request response].include?(type) && props["endpoint"] == value
        when "event" then %w[event listener].include?(type) && props["event_name"] == value
        when "boundary-field" then type == "boundary" && props["field"] == value
        end
        id if found
      end.sort
    end

    def project(result)
      @rows, @links = [], []
      result.fetch("export_shapes").each do |shape|
        path = shape.fetch("module_path")
        fn = node(path, "function", "name" => shape.fetch("exported_name"))
        site = node(path, "return-site", {}, fn)
        link(fn, site, "defines")
        shape.fetch("static_return_shapes").first.fetch("fields").each do |field|
          key = field.fetch("path").split("/", -1).last.gsub("~1", "/").gsub("~0", "~")
          slot = node(path, "property-slot", { "name" => key, "path" => field["path"] }, fn)
          link(slot, site, "aggregates")
          link(node(path, "literal", { "value" => field["value"] }, fn), slot, "writes-property") if field["state"] == "literal"
        end
      end
      result.fetch("calls", []).each do |call|
        next unless call["method"] == "fetch" && call["value"]
        path = call["path"]
        origin = node(path, "literal", "value" => call["value"])
        link(origin, node(path, "request", "endpoint" => call["value"]), "constructs-request")
      end
      { "nodes" => @rows, "relations" => @links, "graph_id" => "jsrg_#{Evidence.digest([@rows, @links])}",
        "limitations" => ["Ruby projects direct exported object returns and literal fetch calls. Other relations require recorded graph data."] }
    end

    def node(path, kind, properties, owner = nil)
      raise Error, "Semantic graph exceeds 32,768 nodes." if @rows.size >= 32_768
      identity = { "module_path" => path, "index" => @rows.size }
      id = "jsrg_node_#{Evidence.digest([@record["evidence_id"], identity])}"
      @rows << { "node_id" => id, "identity" => identity, "kind" => kind, "properties" => properties, "function_node_id" => owner }
      id
    end

    def link(source, target, relation)
      @links << { "source_node_id" => source, "target_node_id" => target, "relation" => relation, "resolution" => "resolved",
        "relation_id" => "jsrg_relation_#{Evidence.digest([source, target, relation])}" }
    end
  end
end
