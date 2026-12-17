module Rea
  # A projection of retained evidence only. All paths are inventory labels.
  class AppleGraph
    NAMES = %w[project_apple_application_graph].freeze
    PROVIDER = { "id" => "rea-apple-application", "name" => "REA Apple application workflows", "version" => "1" }.freeze
    MACH = %w[mach-o mach-o-universal].freeze
    GROUPS = %w[bundle_metadata executables frameworks native_libraries javascript signing privileged_helpers launchd_plists helpers].freeze
    ROLES = { "appex" => "app-extension", "xpc" => "xpc-service", "framework" => "framework",
      "systemextension" => "system-extension", "dext" => "driver-extension", "plugin" => "plug-in",
      "qlgenerator" => "plug-in", "mdimporter" => "plug-in" }.freeze
    RUNTIMES = {
      "react-native" => %w[react.framework reactnative.framework libreactnative.so libreactnativejni.so libhermes_executor.so libhermes.so hermes.framework],
      "unity" => %w[libunity.so unityframework.framework], "flutter" => %w[libflutter.so flutter.framework]
    }.flat_map { |family, names| names.map { |name| [name, family] } }.to_h.freeze
    LIMITATIONS = [
      "Bundle roles follow path conventions. Read each info_plist_path with inspect_plist for CFBundleExecutable, identifiers, declared services and any CarPlay scene declaration; use inspect_signature for CarPlay entitlements.",
      "Bundle identifiers and signing claims require dedicated plist and CMS parsing; this projection reports only exact paths and hashes.",
      "Runtime families are inferred from inventory formats and bounded framework path conventions, not observed runtime loading.",
      "Generic framework and dylib paths do not establish Swift or Objective-C; this inventory projection does not decode language metadata.",
      "Bridge candidates are path-based hypotheses, not observed runtime calls.",
      "A bridge basis is inferred from the native path and is repeated for every managed component."
    ].freeze

    def self.call(name, args)
      records = args.fetch("inventory_evidence")
      raise Error, "Supply 1–1024 inventory records." unless records.is_a?(Array) && records.size.between?(1, 1024)
      result = new(records).project
      ids = result["source_evidence_ids"]
      Evidence.create(records.first["subject"], name, result, provider: PROVIDER, predicate_type: "rea.apple-application-graph",
        parameters: { "inventory_evidence_ids" => ids }, confidence: "inferred", authority: "analyst-inference",
        limitations: result["limitations"], links: ids)
    rescue KeyError, TypeError, NoMethodError, ArgumentError
      raise Error, "Invalid inventory evidence."
    end

    def initialize(records)
      @records = records
      pages = records.uniq(&:object_id).flat_map { |record| pages_for(record) }
      raise Error, "Inventory requires a page." if pages.empty?
      @manifest = pages.first.fetch("manifest")
      @format = @manifest.fetch("root_format")
      raise Error, "Choose IPA, directory, ZIP or DMG inventory." unless %w[ipa directory zip dmg].include?(@format)
      @limits = pages.flat_map { |page| page.fetch("limitations") }.uniq.sort
      @complete = pages.first.fetch("coverage").slice("scope", "status") == { "scope" => "container-entries", "status" => "complete" }
      @directories, @files, @entries, @symlinks = {}, {}, [], []
      @groups = GROUPS.to_h { |key| [key, []] }
      @families, @unavailable, @outside = {}, [], 0
      index(assemble(pages))
    end

    def project
      @roots = roots
      roles = @directories.keys.filter_map do |path|
        role = bundle_role(path)
        [path, role] if role && owner(path, @roots)
      end.to_h.merge(@roots)
      bundles = roles.keys.sort.map { |path| bundle(path, roles) }
      platforms = bundles.filter_map do |item|
        next unless item["role"] == "application"
        next "macos" if item["layout"] == "macos-deep"
        plist = item["info_plist_path"]
        "ios" if plist && item["layout"] == "shallow" && parent(plist) == item["path"]
      end.uniq.sort
      frameworks = roles.select { |_, role| role == "framework" }
      @entries.each { |entry, kind| classify(entry, kind, frameworks) }
      bridges, coverage = candidates
      complete = @complete && @unavailable.empty? && coverage["omitted_candidates"].zero?
      result = @manifest.slice("root_sha256", "root_format").merge(
        "platforms" => platforms, "source_evidence_ids" => @records.map { |r| r["evidence_id"] }.sort,
        "application_roots" => @roots.keys.sort, "bundles" => bundles, "components" => @groups,
        "unavailable_components" => @unavailable, "symlinks" => @symlinks, "runtime_families" => @families.keys.sort,
        "bridge_candidates" => bridges, "bridge_candidate_coverage" => coverage,
        "coverage" => { "status" => complete ? "complete-within-inventory" : "partial", "inventory_complete" => true },
        "limitations" => limitations(bundles, coverage["omitted_candidates"]))
      result.merge("projection_id" => "aap_#{Evidence.digest(result)}")
    end

    private

    def pages_for(record)
      Evidence.verify!(record)
      case record["operation"]
      when "inventory_artifact"
        [page(record)]
      when "inspect_artifact"
        result = record.fetch("normalized_result")
        steps = result.fetch("substeps")
        raise Error, "Incomplete inventory substeps." unless steps.size == result.dig("coverage", "substeps_completed") && steps.any?
        steps.map do |step|
          nested = Evidence.verify!(step.fetch("evidence"))
          graph = page(nested)
          unless nested["operation"] == "inventory_artifact" && nested["evidence_id"] == step["evidence_id"] &&
              nested.dig("subject", "identity") == record.dig("subject", "identity") &&
              result["subject"] == graph["manifest"].slice("manifest_id", "root_artifact_id", "root_sha256", "root_format")
            raise Error, "Inspection differs from its embedded inventory."
          end
          graph
        end
      else raise Error, "Expected inspection or inventory evidence."
      end
    end

    def page(record)
      graph = record.fetch("normalized_result")
      manifest = graph.fetch("manifest")
      identity = record.dig("subject", "identity")
      unless manifest["root_sha256"] == identity["sha256"] && manifest["root_format"] == (identity["format"] || identity["kind"])
        raise Error, "Inventory subject differs from its manifest."
      end
      graph
    end

    def assemble(pages)
      keys = %w[manifest coverage integrity_contradictions root_digest]
      raise Error, "Inventory pages differ." unless pages.all? { |p| p.slice(*keys) == pages.first.slice(*keys) }
      graph = pages.first.slice(*keys).merge("limitations" => @limits)
      { "nodes" => "artifact_id", "occurrences" => "occurrence_id", "edges" => "edge_id" }.each do |key, id|
        rows = {}
        pages.each do |p|
          p.fetch(key).each do |row|
            existing = rows[row.fetch(id)] ||= row
            raise Error, "Conflicting inventory entries." if row != existing
            raise Error, "Inventory exceeds 65,536 entries." if rows.size > 65_536
          end
        end
        order = key == "occurrences" ? "logical_path" : id
        graph[key] = rows.values.sort_by { |row| row.fetch(order) }
      end
      Inventory.validate!(graph)
    end

    def index(graph)
      nodes = graph["nodes"].to_h { |node| [node.fetch("artifact_id"), node.fetch("sha256")] }
      budget = 32 << 20
      graph["occurrences"].each do |row|
        path, kind, id = row.values_at("logical_path", "entry_kind", "artifact_id")
        next if path == "."
        raise Error, "Invalid inventory path." unless path.is_a?(String) && path.bytesize.between?(1, 4096)
        parts = path.split("/", -1)
        if parts.size > 128 || parts.any? { |p| ["", ".", ".."].include?(p) }
          raise Error, "Invalid inventory path."
        end
        @symlinks << path if kind == "symlink"
        if parts.include?("__MACOSX") || parts.last.start_with?("._")
          @sidecars = true
          next
        end
        leaf = parts.pop unless kind == "directory"
        dir = "."
        parts.each do |part|
          children = (@directories[dir] ||= {})
          dir = children[part] ||= dir == "." ? part : "#{dir}/#{part}"
          budget -= dir.bytesize
          raise Error, "Bundle path budget exceeded." if budget.negative?
          @directories[dir] ||= {}
        end
        next unless %w[file slice].include?(kind)
        entry = { "path" => path, "artifact_id" => id, "sha256" => id && nodes.fetch(id), "format" => row.fetch("artifact_format") }
        entry.merge!(row.slice("encrypted", "limitations")) unless id
        (@files[dir] ||= {})[leaf] = entry if kind == "file"
        @entries << [entry, kind]
      end
    end

    def parent(path)
      path.include?("/") ? path.rpartition("/").first : "."
    end

    def owner(path, paths)
      until path == "." || paths.key?(path)
        path = parent(path)
      end
      path if paths.key?(path)
    end

    def child(dir, name, tree = @directories)
      items = tree[dir]
      return unless items
      items[name] || items[items.keys.select { |n| n.casecmp?(name) }.min]
    end

    def roots
      return { "." => "application" } if @format == "directory" && @records.first.dig("subject", "name").match?(/\.app\z/i)
      apps = @directories.keys.select do |dir|
        next false unless dir.match?(/\.app\z/i)
        @format == "ipa" ? parent(dir).casecmp?("Payload") : child(dir, "Contents")
      end.to_h { |dir| [dir, "application"] }
      apps.reject { |path, _| owner(parent(path), apps) }
    end

    def bundle_role(path)
      return unless path.include?(".")
      parts = path.downcase.split("/")
      return unless parts.last.include?(".")
      ext = parts.last.rpartition(".").last
      case ext
      when "app"
        return "login-item" if parts[-3, 2] == %w[library loginitems]
        parts[-2] == "helpers" ? "helper-application" : "nested-application"
      when "bundle"
        { "plugins" => "plug-in", "resources" => "resource-bundle" }.fetch(parts[-2], "bundle")
      else ROLES[ext]
      end
    end

    def bundle(path, roles)
      if (contents = child(path, "Contents"))
        layout, dirs = "macos-deep", [contents]
      elsif (versions = child(path, "Versions"))
        layout = "versioned-framework"
        dirs = @directories[versions].reject { |name, _| name.casecmp?("Current") }.values.sort
      else
        layout, dirs = "shallow", [path]
      end
      if dirs.one?
        dir = dirs.first
        plist = child(dir, "Info.plist", @files) unless layout == "versioned-framework"
        plist ||= child(child(dir, "Resources"), "Info.plist", @files) unless layout == "macos-deep"
      end
      executables = dirs.flat_map do |dir|
        base = layout == "macos-deep" ? child(dir, "MacOS") : dir
        @files.fetch(base, {}).values.filter_map { |item| item["path"] if item["artifact_id"] && MACH.include?(item["format"]) }.sort
      end
      signing = dirs.flat_map do |dir|
        [child(child(dir, "_CodeSignature"), "CodeResources", @files), child(dir, "embedded.provisionprofile", @files),
          child(dir, "embedded.mobileprovision", @files)].compact.map { |item| item["path"] }
      end.sort
      { "path" => path, "parent_path" => path == "." ? nil : owner(parent(path), roles), "role" => roles[path],
        "layout" => layout, "role_basis" => "path-convention", "info_plist_path" => plist&.fetch("path"),
        "executable_candidates" => executables, "signing_paths" => signing }
    end

    def runtime(path)
      segments = path.downcase.split("/")
      segments.each_with_index do |part, i|
        next unless i == segments.size - 1 || part.end_with?(".framework")
        return RUNTIMES[part] if RUNTIMES.key?(part)
      end
      nil
    end

    def classify(item, kind, frameworks)
      path, format = item.values_at("path", "format")
      root = owner(path, @roots)
      return @outside += 1 unless root || @format == "ipa"
      return @unavailable << item unless item["artifact_id"]
      parts = path.downcase.split("/")
      tail = parts.last
      library = tail.end_with?(".dylib", ".so")
      @groups["bundle_metadata"] << item if tail == "info.plist"
      if MACH.include?(format)
        @families["native"] = true
        @groups["executables"] << item if !library || root
      elsif %w[javascript-bundle hermes-bytecode].include?(format)
        @groups["javascript"] << item
        @families["javascript"] = true
      end
      @groups["frameworks"] << item if owner(path, frameworks)
      @groups["native_libraries"] << item if library
      @families["swift-objective-c"] = true if parts.any? { |s| s.match?(/\Alibswift.+\.dylib\z/) }
      family = runtime(path)
      @families[family] = true if family
      if parts.last(2) == %w[_codesignature coderesources] || %w[embedded.mobileprovision embedded.provisionprofile].include?(tail)
        @groups["signing"] << item
      end
      return unless root && kind == "file"
      @groups["helpers"] << item if parts[-3, 2] == %w[contents helpers]
      return unless parts[-4, 2] == %w[contents library]
      @groups["privileged_helpers"] << item if parts[-2] == "launchservices"
      domain = { "launchagents" => "agent", "launchdaemons" => "daemon" }[parts[-2]]
      @groups["launchd_plists"] << item.merge("domain" => domain) if domain && path.end_with?(".plist")
    end

    def candidates
      native = (@groups["executables"] + @groups["native_libraries"]).map { |item| item["path"] }.uniq.sort
      groups = native.group_by { |path| owner(path, @roots) }
      scripts = @groups["javascript"].map { |item| [item["path"], groups.fetch(owner(item["path"], @roots), [])] }
      total = scripts.sum { |_, targets| targets.size }
      rows, bytes = [], 2
      scripts.each do |source, targets|
        targets.each do |target|
          family = runtime(target)
          row = { "source_path" => source, "native_path" => target,
            "basis" => family ? "#{family}-convention" : "javascript-and-native-content" }
          bytes += JSON.generate(row).bytesize + (rows.empty? ? 0 : 1)
          break if bytes > 2 << 20
          rows << row
        end
        break if bytes > 2 << 20
      end
      [rows, { "status" => total == rows.size ? "complete" : "partial", "total_candidates" => total,
        "emitted_candidates" => rows.size, "omitted_candidates" => total - rows.size }]
    end

    def limitations(bundles, omitted)
      notes = @limits.dup
      notes << "Source inventory coverage is partial; absence is unknown." unless @complete
      notes << "No application bundle (Payload/*.app or *.app/Contents) was present in the supplied inventory pages." if @roots.empty?
      if bundles.any? { |b| b["layout"] == "versioned-framework" && !b["info_plist_path"] }
        notes << "A versioned framework has several version directories or no Versions/*/Resources/Info.plist; the Info.plist that Versions/Current selects is unknown because symlink targets are not inventoried."
      end
      notes << "Symlinks are reported by path only; their targets are not inventoried, so bundles are reported at their real paths." if @symlinks.any?
      notes << "#{@outside} inventoried entries outside every application root are not attributed to the application." if @outside.positive?
      notes << "AppleDouble sidecar entries (._* files and __MACOSX/) describe neighbouring files and are excluded from bundle roles." if @sidecars
      notes << "Bridge candidate pairs exceeded the projection safety budget; #{omitted} hypotheses are omitted. Component arrays still include every component from the supplied inventory pages." if omitted.positive?
      notes << "Some inventoried files have no authenticated content identity. Their paths and limitations are retained in unavailable_components; component absence is unknown." if @unavailable.any?
      notes + LIMITATIONS
    end
  end
end
