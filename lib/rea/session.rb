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
    IMPORTED = JSON.parse(File.read(File.expand_path("../../config/rea_inputs.json", __dir__)), symbolize_names: true)
      .transform_keys(&:to_s).freeze
    GROUPS = [Apple, Packages, Captures, Darwin, Wasm, Pe, Electron, ElfTools, Clients,
      Devicetree, Desktop, GoBuild, Rust, Shortcut, V8Cache, KernelModule, Baml, Ledger, PythonPyc, Labview,
      WebScript, WebExport, AppleGraph].freeze
    DESCRIPTIONS = {
      **Guidance::DESCRIPTIONS, **Captures::DESCRIPTIONS, **Wasm::DESCRIPTIONS,
      "compare_javascript_export_shapes" => "Compare properties on two direct object returns from exported JavaScript functions.",
      "trace_javascript_semantics" => "Follow recorded graph edges, direct exported object returns and literal fetch calls in JavaScript evidence.",
      "inspect_desktop_application" => "Identify possible desktop runtimes from local app metadata.",
      "find_changed_behavior" => "Aggregate retained artifact comparisons into static behavior candidates. Requires the linked inventories.",
      "build_reconstruction_obligation_ledger" => "Assess explicitly reviewed obligations against supplied evidence, ownership, dependencies and verifier records.",
      "trace_web_source_location" => "Map a generated point to original positions and embedded text in a caller-paired, local source map.",
      "trace_web_module_imports" => "Trace ES imports from a verified local export with Ruby URL resolution and optional unscoped import mappings.",
      "export_web_scripts" => "Save retained JavaScript from one local page or scenario capture into a new directory with a digest manifest.",
      "project_apple_application_graph" => "Identify Apple bundle roles, components and runtime hints from a complete set of inventory pages.",
      "inspect_adb_client" => "Report the path and version of the selected adb client.",
      "inspect_apktool_client" => "Report the selected Apktool launcher, how it was chosen and its version.",
      "inspect_pcap_client" => "Report the selected TShark and capinfos commands and versions.",
      "inspect_baml" => "Read WPF compiled markup records without loading assemblies or running .NET.",
      "inspect_keyed_archive" => "Read the object table, named roots, class descriptors and UID references in a Foundation keyed archive.",
      "inspect_labview_artifact" => "Read RSRC metadata from a LabVIEW file or the largest supported embedded PE resource.",
      "inspect_macho_function_starts" => "Page declared function starts and data-in-code ranges in one Mach-O slice.",
      "inspect_kernel_module" => "Read an uncompressed ELF kernel module's declarations, symbol version entries and signature metadata.",
      "inspect_elf_notes" => "Read static notes in an ELF file. Core dumps are excluded.",
      "inspect_go_binary" => "Inspect inline Go 1.18+ compiler, module, dependency and build settings in a local executable.",
      "inspect_model_artifact" => "Inspect a safetensors file's tensor declarations and byte ranges without loading weights.",
      "inspect_api_contract" => "Inspect declared OpenAPI operations in local JSON or YAML.",
      "decode_interface_builder" => "Inspect keyed Interface Builder archives in an Apple bundle.",
      "inspect_apple_ips" => "Inspect a local Apple IPS crash report without executable joins.",
      "inspect_pe_certificates" => "List local PE certificate entries and selected PKCS#7 metadata without verifying signatures.",
      "inspect_signature" => "Read signing metadata from a private snapshot with macOS codesign.",
      "inspect_asset_catalog" => "Read Assets.car metadata in an Apple bundle with macOS assetutil."
    }.freeze
    READERS = GROUPS.flat_map { |reader| reader::NAMES.map { |name| [name, reader] } }.to_h.freeze
    TOOLS = {
      **Settings::TOOLS,
      **(READERS.keys + Guidance::NAMES + Reconstruction::NAMES + %w[inspect_file_strings compare_javascript_export_shapes
        trace_javascript_semantics cluster_artifacts find_changed_behavior]).to_h do |name|
        description, *schema = IMPORTED.fetch(name)
        [name, [DESCRIPTIONS.fetch(name, description), *schema]]
      end,
      **Navigation::NAMES.to_h { |name| [name, [Navigation.description(name), *IMPORTED.fetch(name).drop(1)]] },
      **Target::TOOLS,
      **Unknowns::TOOLS,
      **Formats::TOOLS,
      "verify_reconstruction" => ["Replay overall structural-artifact claims against retained comparisons. Inconclusive results open a question.",
        { specification: Verification::SPECIFICATION }, %w[specification]],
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
      "inspect_analysis_view" => ["Project a retained-evidence or evidence-file source. Use summary, page, file-strings, native-inventory or byte-entropy (blocks or runs).",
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
      @settings = Settings.new
      @target = Target.new(absolute: absolute, settings: @settings)
      @lock = Mutex.new
      @records = {}
      @unknowns = []
      @absolute = absolute
    end

    def call(name, arguments)
      @lock.synchronize { dispatch(name, arguments) }
    end

    def dispatch(name, arguments)
      _, properties, required = TOOLS.fetch(name) { raise Error, "Unknown command #{name}." }
      raise Error, "Expected a JSON object." unless arguments.is_a?(Hash)
      args = arguments.transform_keys(&:to_s)
      raise Error, "Missing or unknown arguments for #{name}." unless (args.keys - properties.keys.map(&:to_s)).empty? && (required - args.keys).empty?
      return Guidance.call(name, args) if Guidance::NAMES.include?(name)
      return Reconstruction.call(name, args) if Reconstruction::NAMES.include?(name)
      return @settings.snapshot(args) if name == "inspect_analysis_settings"
      return @settings.update(args) if name == "update_analysis_settings"
      return Unknowns.call(name, args, @unknowns, @records, @target.subject) if Unknowns::TOOLS.key?(name)
      return @target.call(name, args, @records, @unknowns) if Target::TOOLS.key?(name)
      return @target.open_resources(local(args["path"])) if name == "open_bundle_resources"
      # MCP binds the request fields to artifact evidence. The CLI uses input_path.
      inspection = args.dup if @absolute && name == "inspect_artifact"
      if name == "inspect_plist" && !args.key?("path") && @target.resources
        args["path"] = @target.resources.fetch("info_plist_path")
      end
      if %w[inspect_artifact inventory_artifact extract_artifact inspect_plist].include?(name) && !args.key?("path")
        args["path"] = @target.path
        args["expected_sha256"] = @target.sha256
      end
      path_key = (properties.keys & %i[path input_path capture_path]).first
      reader = READERS[name]
      if reader == Darwin && !path_key
        args.merge!("path" => @target.path, "expected_sha256" => @target.sha256)
      elsif reader == Apple && name != "inspect_apple_ips"
        @target.apple_input(args)
      elsif name == "compare_wasm_interfaces"
        %w[left right].each { |key| args[key] = resolve(args[key]) }
      elsif reader == WebExport
        local(args["output_directory"])
        local(args["capture_path"]) if args.key?("capture_path")
        args["capture"] = complete_source(args["capture"]) if args.key?("capture")
      elsif reader == AppleGraph
        items = args["inventory_evidence"]
        raise Error, "Supply 1–1024 inventory records." unless items.is_a?(Array) && items.size.between?(1, 1024)
        args["inventory_evidence"] = items.map { |item| complete_source(item) }
      elsif reader
        local(args.fetch(path_key.to_s)) if path_key
        if reader == WebScript
          local(args.fetch("manifest_path"))
          %w[import_map source_map].each do |key|
            next unless args.key?(key)
            raise Error, "Supply a local #{key}." unless args[key].is_a?(Hash)
            local(args[key]["path"])
          end
        end
        local(args["candidate_path"]) if args.key?("candidate_path")
        %w[glue_paths candidate_paths].each do |key|
          next unless args.key?(key)
          raise Error, "Expected an array of paths." unless args[key].is_a?(Array)
          args[key].each { |file| local(file) }
        end
      elsif path_key
        path = local(args.delete(path_key.to_s))
      end
      case name
      when "capabilities" then return { "version" => VERSION, "tools" => TOOLS.transform_values(&:first) }
      when "get_evidence_bundle" then return Discovery.call(@records.values, unknowns: @unknowns, **args.transform_keys(&:to_sym))
      when "inspect_evidence_bundle" then return Discovery.call(load_records(path), **args.transform_keys(&:to_sym))
      end
      detail = args.delete("detail")
      raise Error, "Choose summary or complete." if detail && !DETAIL[:enum].include?(detail)
      record = case name
      when *Navigation::NAMES
        value = @target.navigation.call(name, args)
        return value if value.key?("result")
        value
      when *READERS.keys then reader.call(name, args)
      when "inspect_file_strings" then FileStrings.call(path, **args.transform_keys(&:to_sym))
      when "inspect_artifact"
        Analysis.new(settings: @settings).call(path, operation: name, inspection_parameters: inspection, **args.transform_keys(&:to_sym))
      when *Formats::TOOLS.keys then Formats.call(name, path, args)
      when "extract_artifact" then Extraction.call(path, settings: @settings, **args.transform_keys(&:to_sym))
      when "import_evidence_bundle" then return import(path)
      when "compare_bundles"
        a, b = args.values_at("left", "right").map { |p| load_records(local(p)).map { |r| r["evidence_id"] } }
        return { "shared" => a & b, "left_only" => a - b, "right_only" => b - a }
      when "inspect_analysis_view" then Views.project(resolve(args["source"]), args["view"])
      when "verify_reconstruction"
        bundle = Evidence.bundle(@records.values, @unknowns)
        Verification.call(name, args.merge("evidence_bundle" => bundle))
      when "find_changed_behavior"
        items = args["comparisons"]
        raise Error, "Supply 1–1024 comparisons." unless items.is_a?(Array) && items.size.between?(1, 1024)
        comparisons = items.map { |item| resolve(item) }
        Changes.new(@records).call(comparisons).tap { comparisons.each { |item| retain(item) } }
      when "cluster_artifacts"
        sources = []
        Families.new(args) do |source|
          item = complete_source(source)
          sources << item
          item
        end.record.tap { retain_sources(sources) }
      when "compare_artifacts"
        sources = args.values_at("left", "right").map { |source| comparison_source(source) }
        Views.compare(*sources).tap { retain_sources(sources) }
      when "compare_application_versions" then Views.compare_modules(resolve(args["left"]), resolve(args["right"]))
      when "compare_javascript_export_shapes"
        ExportShapes.compare(resolve(args.delete("left")), resolve(args.delete("right")), args)
      when "trace_javascript_semantics" then Semantics.new(resolve(args["application"])).trace(args["query"])
      when "trace_application_feature" then Views.trace(resolve(args["application"]), args["seed"], args.fetch("direction", "both"))
      when "inspect_plist" then Plist.call(path, **args.transform_keys(&:to_sym))
      when "inspect_byte_entropy" then Entropy.inspect_file(path, **args.transform_keys(&:to_sym))
      else
        if name == "inspect_sqlite_database" && !args.empty? && !args.key?("table")
          raise Error, "Select a table to sample rows."
        end
        Analysis.new(settings: @settings).call(path, operation: name, **args.transform_keys(&:to_sym))
      end
      # These paths are CLI display metadata and are outside the evidence digest.
      if @absolute && [ElfTools, Devicetree, Desktop, GoBuild, Shortcut, Packages, V8Cache, KernelModule, Baml, PythonPyc, Labview].include?(reader)
        record.delete("caller_input_path")
        record.delete("caller_input_paths")
      end
      case name
      when "project_apple_application_graph" then retain_sources(args["inventory_evidence"])
      when "export_web_scripts" then retain(args["capture"]) if args.key?("capture")
      when "build_reconstruction_obligation_ledger"
        args.dig("evidence_bundle", "records").each { |row| retain(row) }
      when "analyze", "inspect_artifact", "analyze_javascript_application"
        record["normalized_result"].fetch("substeps", []).each { |step| retain(step.fetch("evidence")) }
      end
      retain(record)
      if name == "verify_reconstruction" && (question = Verification.question(record))
        Unknowns.record_once(question, @unknowns, @records)
      end
      if detail == "summary" || (@absolute && !detail && properties[:detail] && JSON.generate(record).bytesize > @settings["delivery.agent_result_budget_bytes"])
        summary = Views.project(record, { "kind" => "summary" })
        retain(summary)
        return summary if %w[inspect_file_strings inspect_byte_entropy].include?(name)
        return { "summary" => summary, "delivery" => { "kind" => "summary", "source" => { "kind" => "retained-evidence", "evidence_id" => record["evidence_id"] } } }
      end
      record
    rescue KeyError, TypeError, NoMethodError => e
      raise unless %w[inspect_analysis_view compare_artifacts compare_application_versions trace_application_feature
        compare_javascript_export_shapes trace_javascript_semantics compare_wasm_interfaces cluster_artifacts find_changed_behavior].include?(name)
      raise Error, "Incompatible evidence or request shape (#{e.class})."
    end

    private :dispatch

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

    # An inline inspection carries its inventory. Verify all links before
    # changing the session so a failed request leaves no partial imports.
    def retain_sources(sources)
      children = sources.flat_map do |source|
        next [] unless source["operation"] == "inspect_artifact"
        source.fetch("normalized_result").fetch("substeps").map do |step|
          child = Evidence.verify!(step.fetch("evidence"))
          id = child.fetch("evidence_id")
          unless step["evidence_id"] == id && source["evidence_links"].include?(id) && step["operation"] == child["operation"]
            raise Error, "Inspection substep does not match its evidence link."
          end
          child
        end
      end
      (children + sources).each { |row| retain(row) }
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
      Analysis.new(settings: @settings).call(local(source["path"]), operation: "inventory_artifact")
    end

    def complete_source(source)
      item = resolve(source)
      return item unless item["operation"] == "inspect_analysis_view" && item.dig("normalized_result", "view", "kind") == "summary"
      parent = item.dig("normalized_result", "parent_evidence_id")
      raise Error, "Invalid summary link." unless item.fetch("evidence_links").include?(parent)
      @records.fetch(parent) { raise Error, "Complete evidence missing from session." }
    rescue TypeError
      raise Error, "Invalid evidence summary."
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
