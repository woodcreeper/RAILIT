module Rea
  class Families
    PROVIDER = { "id" => "rea-artifact-comparison", "name" => "REA artifact comparison", "version" => "1" }.freeze
    SUBJECT = { "identity" => { "kind" => "unknown", "reason" => "derived-from-linked-evidence" },
      "name" => nil, "local_path" => nil }.freeze
    # These strings participate in REA's evidence digest.
    LIMITATIONS = [
      "Content identity is measured; authorship, provenance and licensing are not.",
      "Identical content does not establish identical runtime behaviour or shared source.",
      "Members are comparable only through the inspection parameters each Evidence declares.",
      "A member absent from a family is described as unplaced with its reason, never as different.",
      "A re-packed container with identical members has no shared root digest, so it has no family; that relationship appears only in shared_members or partially_shared_members.",
      "A member whose root digest no other member shares has no family; it is counted in members_without_family and is not evidence of difference from any other member.",
      "Exhausting the returned page is not complete capture; every family remains addressable by paging."
    ].freeze

    def initialize(args)
      @args = args
      members = args.fetch("members")
      max = number("max_members", 64, 2)
      raise Error, "Supply 2–#{max} labelled inventories." unless members.is_a?(Array) && members.size.between?(2, max)
      @count = members.size
      @minimum = number("shared_member_minimum", @count, 2)
      @offset, @limit = number("offset", 0, 0), number("limit", 100)
      @node_limit, @budget = number("max_index_nodes", 250_000), number("max_working_bytes", 256 << 20)
      @budget -= 4096 + 256 * @count
      @examined = @excluded = 0
      @rows, @limits, @roster = [], LIMITATIONS.dup, []
      @graphs = members.map do |item|
        unless item.is_a?(Hash) && item.keys.sort == %w[evidence label] && item["label"].is_a?(String) && !item["label"].empty?
          raise Error, "Each member requires a label and evidence."
        end
        inventory(item["label"], yield(item["evidence"]))
      end
    end

    def record
      scopes = @rows.map { |row| row["coverage_scope"] }.tally
      scope = scopes.key(scopes.values.max) if scopes.values.max * 2 > @count
      complete, unplaced, index = [], [], {}
      outside = directories = inventories = 0
      @rows.each_with_index do |row, i|
        graph = @graphs[i]
        comparable = row["coverage_scope"] == scope
        intact = graph["integrity_contradictions"].empty?
        directory = graph.dig("manifest", "root_format") == "directory"
        if row["coverage_status"] == "complete"
          inventories += 1
          outside += 1 unless comparable
          directories += 1 if directory
        end
        reason = if !intact then "contradictory-integrity"
        elsif row["coverage_status"] != "complete" then "incomplete-inventory"
        elsif !comparable then "incomparable-coverage-scope"
        end
        if reason
          unplaced << row.merge("reason" => reason)
        elsif !directory
          complete << row
        end
        graph["nodes"].each do |node|
          if node["format"] == "directory" || (directory && node["artifact_id"] == graph.dig("manifest", "root_artifact_id"))
            @excluded += 1
            next
          end
          next unless comparable && intact
          group = index[node["artifact_id"]] ||= node.slice("artifact_id", "sha256").merge("formats" => Set.new, "observations" => [])
          group["formats"] << node["format"]
          group["observations"] << @roster[i]
        end
      end
      groups = complete.group_by { |row| row["root_sha256"] }.sort.filter_map do |sha, rows|
        next if rows.size < 2
        { "family_id" => "root-#{sha}", "tier" => "root-sha256",
          "basis" => "Identical root content digest; these members are byte-identical at the inspected root.",
          "members" => sorted(rows) }
      end
      shared, partial, singles = [], [], []
      index.values.sort_by { |row| [-row["observations"].size, row["artifact_id"]] }.each do |row|
        n = row["member_count"] = row["observations"].size
        row["formats"] = row["formats"].sort
        sorted(row["observations"])
        (n == 1 ? singles : n >= @minimum ? shared : partial) << row
      end
      certain = unplaced.empty?
      caveats(certain, scopes.keys.sort, scope, directories)
      page = groups.slice(@offset, @limit) || []
      common = { "members_examined" => @count, "members_with_complete_inventory" => inventories,
        "members_with_unknown_inventory" => @count - inventories, "members_outside_member_scope" => outside,
        "members_without_byte_root_digest" => directories }
      summary = common.merge("families" => groups.size, "families_returned" => page.size,
        "shared_member_groups" => shared.size, "partially_shared_member_groups" => partial.size,
        "unique_members" => certain ? singles.size : nil, "unresolved_member_groups" => certain ? 0 : singles.size,
        "members_without_family" => @count - unplaced.size - groups.sum { |f| f["members"].size })
      coverage = common.merge("nodes_examined" => @examined, "nodes_without_byte_identity" => @excluded,
        "shared_member_minimum" => @minimum, "member_scope" => scope, "families_offset" => @offset, "families_limit" => @limit)
      result = { "status" => certain ? "partitioned" : unplaced.size == @count ? "unknown" : "partial",
        "summary" => summary, "families" => page, "unplaced_members" => sorted(unplaced), "shared_members" => shared,
        "partially_shared_members" => partial, "unique_members" => certain ? singles : [],
        "unresolved_members" => certain ? [] : singles, "coverage" => coverage, "limitations" => @limits.uniq.sort }
      Evidence.create(SUBJECT, "cluster_artifacts", result, parameters: @args.merge("members" => @roster),
        provider: PROVIDER, predicate_type: "rea.artifact-family-clustering", authority: "analyst-inference",
        limitations: result["limitations"], links: @roster.map { |r| r["evidence_id"] })
    end

    private

    def number(key, default, minimum = 1)
      value = @args.fetch(key, default)
      raise Error, "Invalid #{key}." unless value.is_a?(Integer) && value.between?(minimum, 2**53 - 1)
      value
    end

    def sorted(rows) = rows.sort_by! { |row| row.values_at("label", "evidence_id") }

    def inventory(label, record)
      unless %w[inspect_artifact inventory_artifact].include?(record["operation"]) && (graph = Views.inventory(record))
        raise Error, "Choose artifact inspection or inventory evidence."
      end
      manifest, nodes = graph.fetch("manifest"), graph.fetch("nodes")
      unless manifest.is_a?(Hash) && %w[nodes occurrences edges integrity_contradictions limitations].all? { |key| graph[key].is_a?(Array) } &&
          %w[scope status].all? { |key| (value = graph.dig("coverage", key)).is_a?(String) && !value.empty? }
        raise Error, "Invalid inventory or coverage."
      end
      @examined += nodes.size
      @budget -= 1024 * (nodes.size + graph.fetch("edges").size + graph.fetch("occurrences").size)
      @budget -= nodes.size * (1024 + label.encode("UTF-16LE").bytesize)
      raise Error, "Inventory exceeds clustering budget." if @budget.negative? || @examined > @node_limit
      commitment = manifest.slice("root_artifact_id", "graph_sha256")
      payload = graph.slice("nodes", "occurrences", "edges", "integrity_contradictions")
      root = nodes.find { |node| node["artifact_id"] == manifest["root_artifact_id"] }
      unless root && manifest["root_sha256"] == root["sha256"] && manifest["node_count"] == nodes.size &&
          manifest["occurrence_count"] == graph["occurrences"].size && manifest["edge_count"] == graph["edges"].size &&
          Evidence.digest(payload) == commitment["graph_sha256"] && manifest["manifest_id"] == "agm_#{Evidence.digest(commitment)}" &&
          nodes.all? { |node| valid_node?(node) } &&
          nodes.uniq { |node| node["artifact_id"] }.size == nodes.size
        raise Error, "Inventory manifest differs from recorded nodes."
      end
      id = { "label" => label, "evidence_id" => record["evidence_id"] }
      @roster << id
      @rows << id.merge(manifest.slice("manifest_id", "root_sha256")).merge(
        "coverage_status" => graph.dig("coverage", "status"), "coverage_scope" => graph.dig("coverage", "scope"))
      graph.fetch("limitations").each { |item| @limits << "#{label}: #{item}" }
      graph
    end

    def valid_node?(node)
      sha = node.fetch("sha256")
      sha.is_a?(String) && Evidence::SHA.match?(sha) && node["format"].is_a?(String) &&
        node["artifact_id"] == Inventory.artifact_id(sha, node["content_state"])
    end

    def caveats(certain, scopes, scope, directories)
      @limits << "Unique members cannot be established while any selected inventory is incomplete, contradictory, or outside the comparable scope; observed shared content remains reported." unless certain
      if scopes.size > 1
        prefix = "Members declare different inventory coverage scopes (#{scopes.join(", ")})"
        @limits << (scope ? "#{prefix}; only #{scope} members were clustered." : "#{prefix} with no strict majority; nothing was clustered and no member is described as different.")
      end
      @limits << "#{directories} of #{@count} members have a root digest derived from their inventory graph rather than the root's own bytes; that digest cannot support a byte-identity claim, so none of them is ever placed in a root-sha256 family." if directories.positive?
      @limits << "#{@excluded} directory nodes are excluded from the member index: their identity covers member names and child identities, not bytes, so it cannot support a shared or unique content claim." if @excluded.positive?
      @limits << "A member counts as shared only when it appears in at least #{@minimum} of #{@count} members; members below that threshold are reported separately as partially shared, never dropped." if @minimum <= @count
    end
  end
end
