module Rea
  module Formats
    class Nuget < Package
      NAME = "REA NuGet nupkg reader"
      LIMITATIONS = [
        "This workflow reads the .nupkg ZIP and .nuspec metadata without restoring, executing, or contacting a NuGet feed.",
        "Member roles are derived from NuGet folder conventions in the ZIP names; they are not restore-time asset selection.",
        "Dependency version ranges are recorded as spelled in the .nuspec; restore results are unknown.",
        "Directory ZIP markers are omitted from contents; only file members are listed."
      ].freeze
      FOLDERS = %w[lib ref runtimes native analyzers build buildTransitive buildMultiTargeting content contentFiles tools].to_h { |name| [name.downcase, name] }.freeze
      RELATIONS = "http://schemas.openxmlformats.org/package/2006/relationships"
      MANIFEST = "http://schemas.microsoft.com/packaging/2010/07/manifest"

      def parse(bytes)
        files = inventory(bytes) { |path| { "role" => role(path.downcase) } }
        report = { "identity" => nil, "license" => nil, "repository" => nil, "dependency_groups" => [], "nuspec" => nil,
          "contents" => files, "limitations" => @limitations }
        path, source = select_nuspec
        if path
          if @entries.fetch(path).encrypted?
            @limitations << "Selected .nuspec #{JSON.generate(path)} is encrypted and was not extracted."
          else
            data = read_member(path, "max_nuspec_bytes")
            parse_metadata(data, report)
          end
          report["nuspec"] = { "path" => path, "source" => source, "bytes" => data&.bytesize }
        end
        report["coverage"] = { "status" => "complete", "entries" => files.size, "examined_nuspec_bytes" => data&.bytesize || 0 }
        report
      end

      private

      def role(lower)
        return "opc" if lower == "[content_types].xml" || lower.start_with?("_rels/", "package/") || lower.end_with?(".rels")
        return FOLDERS.fetch(lower.partition("/").first, "unknown") if lower.include?("/")
        lower.end_with?(".nuspec") ? "nuspec" : "unknown"
      end

      def targets
        files = @entries.keys.select { |path| path.casecmp?("_rels/.rels") }
        return {} if files.empty?
        if files.size > 1
          @limitations << "More than one ZIP member is the OPC relationships part; relationships were not followed and the .nuspec was selected by ZIP name when possible."
          return {}
        end
        if @entries.fetch(files.first).encrypted?
          @limitations << "OPC relationships member is encrypted and was not extracted."
          return {}
        end
        root = xml(read_member(files.first, "max_nuspec_bytes"), "OPC relationships",
          malformed: "OPC relationships are not well-formed XML; the .nuspec was selected by ZIP name when possible.",
          doctype: "OPC relationships declare a document type, which is unsupported; the .nuspec was selected by ZIP name when possible.")
        return {} unless root
        unless root.name == "Relationships" && root.namespace&.href == RELATIONS
          @limitations << "OPC relationships root is not Relationships in the OPC namespace; the .nuspec was selected by ZIP name when possible."
          return {}
        end
        paths = {}
        children(root, "Relationship").each do |node|
          target = clean(node["Target"])
          next unless target && clean(node["Type"]) == MANIFEST
          name = url(target)["url"]
          label = name ? JSON.generate(name) : "[URL withheld]"
          if node["TargetMode"] == "External"
            @limitations << "OPC manifest relationship Target #{label} is external and was not followed."
          elsif node["TargetMode"] && node["TargetMode"] != "Internal"
            @limitations << "OPC manifest relationship Target #{label} has an invalid TargetMode and was not followed."
          elsif target.match?(%r{\A(?:[a-z][a-z0-9+.-]*:|//)}i)
            @limitations << "OPC manifest relationship Target #{label} has a URI scheme or authority and was not followed."
          else
            segments = []
            target.tr("\\", "/").split("/").each do |part|
              next if part.empty? || part == "."
              if part == ".."
                break if segments.pop.nil?
              else
                segments << part
              end
            end
            if segments.empty?
              @limitations << "OPC manifest relationship Target #{label} leaves the package and was not followed."
            else
              paths[segments.join("/")] ||= label
            end
          end
        end
        paths
      end

      def select_nuspec
        paths = targets
        unless paths.empty?
          lookup = paths.keys.to_h { |p| [p.downcase, true] }
          matches = @entries.keys.select { |p| lookup.key?(p.downcase) }
          if matches.size > 1
            @limitations << "OPC manifest relationships resolve to more than one .nuspec ZIP member; identity was not decoded."
            return
          elsif matches.one?
            @limitations << "The OPC manifest relationship matched a .nuspec member by case-insensitive ZIP name." unless paths.include?(matches.first)
            return [matches.first, "opc-relationship"]
          elsif paths.one?
            @limitations << "OPC manifest relationship Target #{paths.values.first} is missing from the package; identity was not decoded from that path."
          end
        end
        roots = @entries.keys.grep(%r{\A[^/]*\.nuspec\z}i)
        return [roots.first, "root-nuspec"] if roots.one?
        @limitations << (roots.empty? ? "No .nuspec was selected." : "Multiple root .nuspec members are present; identity was not decoded.")
        nil
      end

      def parse_metadata(data, report)
        root = xml(data, "The selected .nuspec")
        return unless root
        return @limitations << "The selected .nuspec root element is not package." unless root.name == "package"
        metadata = root.element_children.find { |e| e.name == "metadata" }
        return @limitations << "The selected .nuspec has no metadata element." unless metadata
        report["identity"] = {
          "id" => direct_text(children(metadata, "id").first),
          "version" => direct_text(children(metadata, "version").first),
          "authors" => publisher_text(metadata, "authors"),
          "description" => publisher_text(metadata, "description"),
          "development_dependency" => boolean(direct_text(children(metadata, "developmentDependency").first))
        }
        if (license = children(metadata, "license").first)
          type = clean(license["type"])&.downcase
          report["license"] = { "type" => %w[expression file].include?(type) ? type : nil, "value" => direct_text(license) }
        end
        if (repo = children(metadata, "repository").first)
          report["repository"] = %w[type commit branch].to_h { |k| [k, clean(repo[k])] }.merge(url(clean(repo["url"])))
        end
        containers = children(metadata, "dependencies")
        groups = containers.flat_map { |c| children(c, "group") }
        ungrouped = containers.flat_map { |c| children(c, "dependency") }
        if groups.any?
          if ungrouped.any?
            @limitations << "#{ungrouped.size} ungrouped <dependency> element(s) beside <group> elements were omitted: NuGet's restore-time NuspecReader reads only the groups when any group is present, and nuget pack refuses this mix."
          end
          report["dependency_groups"] = groups.map { |g| group(children(g, "dependency"), clean(g["targetFramework"])) }
        elsif ungrouped.any?
          report["dependency_groups"] = [group(ungrouped, nil)]
        end
        if report["identity"].except("development_dependency").values.none?
          @limitations << "The selected .nuspec metadata did not include id, version, authors, or description."
        end
      end

      def publisher_text(metadata, name)
        metadata.element_children.each do |node|
          next unless node.name.casecmp?(name) && node.element_children.empty? && !node.text.empty?
          scope = node
          while scope.element?
            case scope["xml:space"]
            when "preserve" then return clean(node.text) && node.text
            when "default" then break
            end
            scope = scope.parent
          end
          value = clean(node.text)
          return value if value || node.children.any?(&:cdata?)
        end
        nil
      end

      def group(nodes, framework)
        rows = nodes.map { |e| %w[id version include exclude].to_h { |key| [key, clean(e[key])] } }
        { "target_framework" => framework, "dependencies" => rows }
      end
    end
  end
end
