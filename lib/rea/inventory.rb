module Rea
  class Inventory
    PROVIDER = { "id" => "rea-artifact-graph", "name" => "REA safe artifact graph provider", "version" => "1" }.freeze
    CONTAINERS = %w[directory zip tar asar].freeze

    def initialize
      @nodes = {}
      @entries = {}
    end

    def add(name, data, format, executable, sha: nil, architecture: nil, size: nil, attributes: {})
      kind = format == "directory" ? "directory" : "file"
      category = case format
      when *CONTAINERS then "container"
      when "elf", "pe", "mach-o", "mach-o-universal" then "executable"
      when "javascript-bundle" then "javascript"
      when "source-map", "plist" then format
      else "resource"
      end
      sha ||= Digest::SHA256.hexdigest(data) if data
      node_format = %w[javascript-bundle source-map asar].include?(format) ? "file" : format
      state = name == "." ? "materialized" : "embedded"
      @entries[name] = {
        "logical_path" => name, "entry_kind" => kind, "artifact_kind" => category, "artifact_format" => format,
        "declared_size" => size || data&.bytesize, "compressed_size" => nil, "executable" => executable,
        "encrypted" => false, "hash_status" => "verified", "source_location" => nil, "limitations" => [],
        "relationship_coverage" => "complete",
        "artifact_id" => sha && node(sha, node_format, data&.bytesize || 0, state, architecture)
      }.merge(attributes)
    end

    def tree_digest
      hash = Digest::SHA256.new
      hash << "rea-directory-tree\0" << [1, @entries.size].pack("NQ>")
      @entries.sort.each do |name, entry|
        file = entry["entry_kind"] == "file"
        hash << [file ? 1 : 2, name.bytesize].pack("CQ>") << name.b
        hash << [@nodes.fetch(entry["artifact_id"])["sha256"]].pack("H*") if file
      end
      hash.hexdigest
    end

    def evidence(subject, metadata: nil, limitations: [])
      root = @entries.fetch(".")
      root["format_metadata"] = metadata if metadata
      root_id = root["artifact_id"]
      rows = @entries.sort.map(&:last)
      children = Hash.new { |h, key| h[key] = [] }
      rows.each do |row|
        name = row["logical_path"]
        facts = if name == "."
          { "root" => root_id }
        else
          parent = @entries.fetch(File.dirname(name), root)
          raise Error, "Member under a non-directory." if parent != root && parent["entry_kind"] != "directory"
          children[parent["logical_path"]] << row
          row.slice("entry_kind", "logical_path").merge("root_artifact_id" => root_id)
        end
        row["occurrence_id"] = "occ_#{Evidence.digest(facts)}"
      end
      edges = []
      rows.reverse_each do |row|
        name = row["logical_path"]
        items = children[name]
        unless row["artifact_id"]
          refs = items.map { |v| v.slice("artifact_id", "entry_kind").merge("name" => File.basename(v["logical_path"])) }
          sha = Evidence.digest("children" => refs, "kind" => "directory")
          row["artifact_id"] = node(sha, "directory", 0, "virtual", nil)
        end
        items.each do |child|
          child["parent_occurrence_id"] = row["occurrence_id"]
          edge = { "parent_artifact_id" => row["artifact_id"], "relation" => "contains", "occurrence_id" => child["occurrence_id"] }
          identity = edge.merge("logical_path" => child["logical_path"], "child_artifact_id" => child["artifact_id"])
          edges << edge.merge("edge_id" => "edge_#{Evidence.digest(identity)}", "producer" => nil)
        end
      end
      root["parent_occurrence_id"] = nil
      edges.sort_by! { |e| e["edge_id"] }.each_with_index { |edge, i| edge["ordinal"] = i }
      graph = { "nodes" => @nodes.sort.map(&:last), "occurrences" => rows, "edges" => edges, "integrity_contradictions" => [] }
      commitment = { "root_artifact_id" => root_id, "graph_sha256" => Evidence.digest(graph) }
      format = root["artifact_format"]
      graph["manifest"] = commitment.merge(
        "manifest_id" => "agm_#{Evidence.digest(commitment)}", "root_format" => format,
        "root_sha256" => @nodes.fetch(root_id)["sha256"], "node_count" => @nodes.size,
        "occurrence_count" => rows.size, "edge_count" => edges.size
      )
      if format == "directory"
        graph["root_digest"] = subject["identity"].except("kind").merge("status" => "complete", "member_count" => rows.size - 1)
      end
      scope = CONTAINERS.include?(format) ? "container-entries" : "root"
      limitations += ["Inventory covers root bytes only; child container entries were not examined."] if scope == "root"
      graph.merge!("coverage" => { "scope" => scope, "status" => "complete" }, "provenance" => [], "limitations" => limitations)
      Evidence.create(subject, "inventory_artifact", graph, parameters: { "integrity_policy" => "fail" },
        provider: PROVIDER, confidence: "observed", limitations: limitations)
    end

    def self.validate!(graph)
      raise Error, "Invalid inventory." unless graph.is_a?(Hash)
      manifest, nodes = graph.values_at("manifest", "nodes")
      unless manifest.is_a?(Hash) && graph["coverage"].is_a?(Hash) && %w[nodes occurrences edges integrity_contradictions limitations].all? { |key| graph[key].is_a?(Array) } &&
          %w[scope status].all? { |key| (value = graph.dig("coverage", key)).is_a?(String) && !value.empty? }
        raise Error, "Invalid inventory or coverage."
      end
      raise Error, "Invalid inventory entries." unless nodes.all?(Hash) && graph["limitations"].all?(String)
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
      graph
    end

    def self.valid_node?(node)
      sha = node["sha256"]
      sha.is_a?(String) && Evidence::SHA.match?(sha) && node["format"].is_a?(String) &&
        node["artifact_id"] == Inventory.artifact_id(sha, node["content_state"])
    end

    def self.artifact_id(sha, state)
      facts = { "sha256" => sha }
      facts["content_state"] = state if state == "virtual"
      "art_#{Evidence.digest(facts)}"
    end

    private

    def node(sha, format, size, state, architecture)
      id = Inventory.artifact_id(sha, state)
      @nodes[id] ||= {
        "artifact_id" => id, "format" => format, "sha256" => sha, "size" => size, "media_type" => nil,
        "architecture" => architecture, "content_state" => state, "limitations" => []
      }
      id
    end
  end
end
