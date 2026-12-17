module Rea
  class Session
    PATH = { type: "string", minLength: 1, description: "Absolute local path" }.freeze
    NUMBER = { type: "integer", minimum: 0 }.freeze
    OBJECT = { type: "object" }.freeze
    DETAIL = { type: "string", enum: %w[summary complete] }.freeze
    DISCOVERY = { detail: { type: "string", enum: %w[summary records links complete] },
                  filters: OBJECT, offset: NUMBER, limit: NUMBER, linked_evidence_id: { type: "string" },
                  traversal: { type: "string", enum: %w[direct retained-closure] },
                  link_status: { type: "string", enum: %w[missing retained all] } }.freeze
    TOOLS = {
      **Target::TOOLS,
      **Unknowns::TOOLS,
      **Formats::TOOLS,
      "extract_artifact" => ["Write selected members of a local directory or archive to a new directory.",
        { path: PATH, output_root: PATH, occurrence_ids: { type: "array", items: { type: "string" }, minItems: 1, uniqueItems: true },
          integrity_policy: { type: "string", enum: ["fail"] }, detail: DETAIL }, []],
      "analyze" => ["Select a static analysis for a local file or directory.", { path: PATH, detail: DETAIL }, %w[path]],
      "inspect_artifact" => ["Read an artifact, inventory its members and inspect supported content.", { path: PATH, integrity_policy: { type: "string", enum: ["fail"] }, detail: DETAIL }, []],
      "inventory_artifact" => ["Hash files and list content nodes, occurrences and containment edges.", { path: PATH, integrity_policy: { type: "string", enum: ["fail"] }, detail: DETAIL }, []],
      "analyze_javascript_application" => ["Find local modules, imports, exports and selected Electron and browser calls.", { input_path: PATH, detail: DETAIL }, %w[input_path]],
      "inspect_plist" => ["Read a local XML or binary plist as data without launching its app.", { path: PATH }, []],
      "inspect_byte_entropy" => ["Measure byte entropy for a file and a block window.",
        { path: PATH, block_size: { type: "integer", enum: (8..16).map { |n| 2**n }, default: 4096, description: "Block size in bytes" }, offset: NUMBER.merge(default: 0, description: "First byte offset"), length: NUMBER.merge(description: "Number of bytes to inspect"), detail: DETAIL }, %w[path]],
      "inspect_sqlite_database" => ["Read SQLite schema and optionally sample an ordinary table.",
        { path: PATH, table: { type: "string" }, columns: { type: "array", items: { type: "string" } }, row_limit: NUMBER, row_offset: NUMBER, detail: DETAIL }, %w[path]],
      "inspect_analysis_view" => ["Project a source (retained-evidence with evidence_id or evidence-file with path). Use view kind summary or page with collection, offset and limit.",
        { source: OBJECT, view: OBJECT }, %w[source view]],
      "compare_artifacts" => ["Compare two inventories by logical path. Each side accepts kind path with a local path, evidence-file, retained-evidence or inline evidence.",
        { left: OBJECT, right: OBJECT }, %w[left right]],
      "compare_application_versions" => ["Compare imports and exports across two Railit JavaScript analyses by module path.",
        { left: OBJECT, right: OBJECT }, %w[left right]],
      "trace_application_feature" => ["Follow local imports from an application evidence source. Seed kind module, value a module path.",
        { application: OBJECT, seed: OBJECT, direction: { type: "string", enum: %w[forward backward both] } }, %w[application seed]],
      "get_evidence_bundle" => ["Return retained evidence. Filter by operation, target_sha256 or evidence_id.", DISCOVERY, []],
      "inspect_evidence_bundle" => ["Page saved records, metadata or links from an evidence file.", DISCOVERY.merge(path: PATH), %w[path]],
      "capabilities" => ["List available local operations.", {}, []],
      "import_evidence_bundle" => ["Check and retain a bundle from a file.", { path: PATH }, %w[path]],
      "compare_bundles" => ["Compare two evidence bundles by record identity.", { left: PATH, right: PATH }, %w[left right]]
    }.freeze

    def initialize(absolute: false)
      @target = Target.new(absolute: absolute)
      @records = {}
      @unknowns = []
      @absolute = absolute
    end

    def call(name, arguments)
      _, properties, required = TOOLS.fetch(name) { raise Error, "Unknown command #{name}." }
      raise Error, "Expected a JSON object." unless arguments.is_a?(Hash)
      args = arguments.transform_keys(&:to_s)
      raise Error, "Missing or unknown arguments for #{name}." unless (args.keys - properties.keys.map(&:to_s)).empty? && (required - args.keys).empty?
      return Unknowns.call(name, args, @unknowns, @records, @target.subject) if Unknowns::TOOLS.key?(name)
      return @target.call(name, args, @records, @unknowns) if Target::TOOLS.key?(name)
      if %w[inspect_artifact inventory_artifact extract_artifact inspect_plist].include?(name) && !args.key?("path")
        args["path"] = @target.path
        args["expected_sha256"] = @target.sha256
      end
      path_key = properties.keys.find { |key| key == :path || key == :input_path }
      path = local(args.delete(path_key.to_s)) if path_key
      case name
      when "capabilities" then return { "version" => VERSION, "tools" => TOOLS.transform_values(&:first) }
      when "get_evidence_bundle" then return Discovery.call(@records.values, unknowns: @unknowns, **args.transform_keys(&:to_sym))
      when "inspect_evidence_bundle" then return Discovery.call(load_records(path), **args.transform_keys(&:to_sym))
      end
      detail = args.delete("detail")
      raise Error, "Choose summary or complete." if detail && !DETAIL[:enum].include?(detail)
      record = case name
      when *Formats::TOOLS.keys then Formats.call(name, path, args)
      when "extract_artifact" then Extraction.call(path, **args.transform_keys(&:to_sym))
      when "import_evidence_bundle" then return import(path)
      when "compare_bundles"
        a, b = args.values_at("left", "right").map { |p| load_records(local(p)).map { |r| r["evidence_id"] } }
        return { "shared" => a & b, "left_only" => a - b, "right_only" => b - a }
      when "inspect_analysis_view" then Views.project(resolve(args["source"]), args["view"])
      when "compare_artifacts"
        sources = args.values_at("left", "right").map { |source| comparison_source(source) }
        Views.compare(*sources).tap { sources.each { |source| retain(source) } }
      when "compare_application_versions" then Views.compare_modules(resolve(args["left"]), resolve(args["right"]))
      when "trace_application_feature" then Views.trace(resolve(args["application"]), args["seed"], args.fetch("direction", "both"))
      when "inspect_plist" then Plist.call(path, **args.transform_keys(&:to_sym))
      when "inspect_byte_entropy" then Entropy.inspect_file(path, **args.transform_keys(&:to_sym))
      else
        if name == "inspect_sqlite_database" && !args.empty? && !args.key?("table")
          raise Error, "Select a table to sample rows."
        end
        Analysis.new.call(path, operation: name, **args.transform_keys(&:to_sym))
      end
      if %w[analyze inspect_artifact analyze_javascript_application].include?(name)
        record["normalized_result"].fetch("substeps", []).each { |step| retain(step.fetch("evidence")) }
      end
      retain(record)
      if detail == "summary" || (@absolute && !detail && properties[:detail] && JSON.generate(record).bytesize > 32_768)
        summary = Views.project(record, { "kind" => "summary" })
        retain(summary)
        return { "summary" => summary, "delivery" => { "kind" => "summary", "source" => { "kind" => "retained-evidence", "evidence_id" => record["evidence_id"] } } }
      end
      record
    rescue KeyError, TypeError, NoMethodError => e
      raise unless %w[inspect_analysis_view compare_artifacts compare_application_versions trace_application_feature].include?(name)
      raise Error, "Incompatible evidence or request shape (#{e.class})."
    end

    def import(path)
      rows = load_records(path)
      before = @records.size
      merged = Evidence.merge_unknowns(@unknowns, rows.unknowns, @records.values + rows)
      added = merged.size - @unknowns.size
      @unknowns = merged
      rows.each { |r| retain(r) }
      { "imported" => @records.size - before, "unknowns_added" => added, "total" => @records.size }
    end

    private

    def retain(record)
      @records[record.fetch("evidence_id")] = record
    end

    def local(path)
      Rea.path(path)
      raise Error, "MCP requires absolute paths." if @absolute && !path.start_with?("/")
      path
    end

    def load_records(path)
      Evidence.records(Rea.json(Rea.read(Rea.path(path))))
    end

    def comparison_source(source)
      source = source.transform_keys(&:to_s) if source.is_a?(Hash)
      return resolve(source) unless source.is_a?(Hash) && source["kind"] == "path"
      unless (source.keys - %w[kind path integrity_policy]).empty? && source.fetch("integrity_policy", "fail") == "fail"
        raise Error, "A path source accepts path and optional integrity_policy fail."
      end
      Analysis.new.call(local(source["path"]), operation: "inventory_artifact")
    end

    def resolve(source)
      raise Error, "Expected an evidence source." unless source.is_a?(Hash)
      id = source["evidence_id"]
      case source["kind"]
      when "retained-evidence"
        @records.fetch(id) { raise Error, "Evidence missing from this session." }
      when "evidence-file"
        rows = load_records(local(source["path"]))
        rows.select! { |r| r["evidence_id"] == id } if id
        raise Error, "Select exactly one matching evidence_id." unless rows.size == 1
        rows.first
      else Evidence.verify!(source)
      end
    end
  end
end
