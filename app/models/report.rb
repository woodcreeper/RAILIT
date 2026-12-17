class Report
  SAMPLE = "sample"
  attr_reader :record, :result, :tables, :name, :sha, :format

  def self.sample
    Rails.cache.fetch("example") do
      Rea::Analysis.new.call(Rails.root.join("examples/orbit-notes").to_s)
    end
  end

  def initialize(record)
    @record = record
    @result = record.fetch("normalized_result")
    identity = record.dig("subject", "identity")
    @name = record.dig("subject", "name")
    @sha = identity["sha256"]
    @format = identity.fetch("format", identity["kind"])
    @tables = {}
    if (inventory = Rea::Views.inventory(record))
      nodes = inventory["nodes"].index_by { |n| n["artifact_id"] }
      rows = inventory["occurrences"].filter_map do |entry|
        next unless entry["entry_kind"] == "file"
        next if entry["logical_path"] == "." && inventory.dig("coverage", "scope") == "container-entries"
        path = entry["logical_path"] == "." ? name : entry["logical_path"]
        [path, entry["artifact_format"], entry["declared_size"], nodes.dig(entry["artifact_id"], "sha256")]
      end
      table("Files", ["Path", "Format", "Size", "SHA-256"], rows)
    end
    table("Changes", ["Path", "Status", "Before", "After"], result.fetch("rows", []).map do |r|
      [r["logical_path"], r["status"], r.dig("before", "sha256"), r.dig("after", "sha256")]
    end)
    table("Modules", %w[Module Imports Exports], fields("modules", "path", "imports", "exports"))
    table("Imports", ["From", "Specifier", "Resolved path"], fields("imports", "from", "specifier", "to"))
    table("Calls", ["Source", "Method", "Argument", "Offset"], fields("calls", "path", "method", "value", "offset"))
    table("Packages", ["Path", "Name", "Version", "Main"], fields("packages", "path", "name", "version", "main"))
    table("Source maps", ["Path", "Sources"], fields("source_maps", "path", "sources"))
    table("Headers", ["Path", "Format", "Architecture", "Header fields"], result.fetch("headers", []).map do |h|
      [h["path"], h["format"], h["architecture"], h.except("path", "format", "architecture")]
    end)
    table("Schema", ["Type", "Name", "Definition"], result.fetch("schema", []))
    table("Entropy", ["Offset", "Length", "Bits per byte"], entropy.fetch("blocks", []).map { |b| b.values_at("offset", "length", "entropy") })
    table("Limitations", ["Analysis limits"], record.fetch("limitations"))
  end

  def entropy = result.fetch("entropy", {})
  def comparison? = record["operation"] == "compare_artifacts"
  def inventory? = !!Rea::Views.inventory(record)

  def metrics
    return result["counts"].merge("unchanged" => result["unchanged"]) if comparison?
    return { "tables" => result["tables"].size, "schema objects" => result["schema"].size } if result["tables"]
    values = tables.slice("Files", "Modules", "Imports", "Calls").transform_values { |t| t[:rows].size }
    values["bits / byte"] = entropy["file_entropy"] if entropy.any?
    values
  end

  def diagram
    links = result.fetch("imports", []).select { |edge| edge["to"] }
    return if links.empty?
    outgoing = links.group_by { |edge| edge["from"] }
    start = result.dig("packages", 0, "main")
    start = outgoing.max_by { |_, list| list.size }.first unless outgoing.key?(start)
    layers = [[start]]
    2.times do
      names = layers.last.flat_map { |n| outgoing.fetch(n, []).pluck("to") }.uniq - layers.flatten
      break if names.empty?
      layers << names.first(3)
    end
    return if layers.one?
    points = {}
    layers.each_with_index do |layer, i|
      layer.each_with_index { |n, j| points[n] = [85 + i * (490 / (layers.size - 1)), 110 + (j - (layer.size - 1) / 2.0) * 74] }
    end
    edges = links.filter_map do |edge|
      a, b = points.values_at(edge["from"], edge["to"])
      [a, b] if a && b && b.first > a.first
    end
    [points, edges]
  end

  def entropy_points
    blocks = entropy["blocks"]
    width = (blocks.length / 160.0).ceil
    blocks.each_slice(width).with_index.map do |slice, i|
      x = 660.0 * i * width / blocks.length
      y = 180 - 19 * slice.sum { |row| row["entropy"] } / slice.size
      "#{x.round},#{y.round}"
    end.join(" ")
  end

  private

  def table(title, columns, rows)
    @tables[title] = { columns: columns, rows: rows } if rows.any?
  end

  def fields(group, *keys)
    result.fetch(group, []).map { |row| row.values_at(*keys) }
  end
end
