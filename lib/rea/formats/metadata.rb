module Rea
  module Formats
    class Metadata < Reader
      NAME = "REA Maven POM and Gradle module metadata reader"
      LIMITATIONS = [
        "This workflow reads a Maven POM or Gradle module-metadata document without running Maven or Gradle, resolving a dependency tree, or contacting a repository.",
        "Requested versions, ranges, and property spellings are recorded as written; interpolation and parent/BOM inheritance are not performed."
      ].freeze
      POM_NAMESPACE = "http://maven.apache.org/POM/"
      PROPERTY = /\$\{[^}]+\}/
      GRADLE_BOUND = /[^\s,\[\]()]+/
      GRADLE_RANGE = /\A(?:[\[\](]\s*#{GRADLE_BOUND}\s*,\s*#{GRADLE_BOUND}\s*[\[\])]|\(\s*,\s*#{GRADLE_BOUND}\s*[\[\])]|[\[\](]\s*#{GRADLE_BOUND}\s*,\s*\)|\[\s*#{GRADLE_BOUND}\])\z/

      def parse(bytes)
        @remaining = @limits.fetch("report_limits").dup
        @unresolved = []
        text = bytes.delete_prefix("\xef\xbb\xbf".b)
        result = text.lstrip.start_with?("{") ? gradle(Rea.json(text)) : pom(bytes)
        result.merge("coverage" => { "status" => "complete", "examined_bytes" => bytes.bytesize },
          "unresolved" => @unresolved, "limitations" => @limitations)
      end

      private

      def charge(key, amount = 1)
        @remaining[key] -= amount
        raise Error, "Exceeded report_limits.#{key}." if @remaining[key].negative?
      end

      def track(row, owner, index = nil, parent: false)
        row.slice("group_id", "artifact_id", "version", "packaging", "scope", "type", "classifier", "optional_spelling").each do |key, value|
          field = key == "optional_spelling" ? "optional" : key
          locator = { "field" => field, "owner" => owner, "index" => index }
          if value.nil? && %w[group_id artifact_id version].include?(field)
            inherited = parent && field != "artifact_id"
            charge("unresolved_records")
            @unresolved << locator.merge("kind" => inherited ? "parent-coordinate" : "missing-coordinate",
              "reference" => "#{inherited ? "parent" : owner}.#{field}")
          end
          value.to_s.scan(PROPERTY).uniq.each do |reference|
            charge("unresolved_records")
            @unresolved << locator.merge("kind" => "property", "reference" => reference)
          end
        end
        row
      end

      def version_kind(text, gradle: false)
        return "missing" unless text
        return "property" if PROPERTY.match?(text)
        return "range" if gradle ? GRADLE_RANGE.match?(text) : text.start_with?("[", "(")
        return "dynamic" if gradle && (text.end_with?("+") || text.start_with?("latest."))
        "literal"
      end

      def single(node, name)
        matches = children(node, name)
        raise Error, "Duplicate Maven #{name}." if matches.size > 1
        matches.first
      end

      def text(node, name = nil)
        node = single(node, name) if name
        return unless node
        raise Error, "Nested Maven text value." if node.element_children.any?
        clean(node.text)
      end

      def coordinates(node)
        { "group_id" => text(node, "groupId"), "artifact_id" => text(node, "artifactId"), "version" => text(node, "version") }
      end

      def pom(bytes)
        root = xml(bytes, "Maven POM", required: true)
        raise Error, "Expected a Maven POM." unless root&.name == "project"
        namespace = root.namespace&.href.to_s
        model = text(root, "modelVersion")
        if namespace.start_with?(POM_NAMESPACE)
          declared = namespace.delete_prefix(POM_NAMESPACE)
          raise Error, "Unsupported Maven model." unless ([declared, model].compact - %w[4.0.0 4.1.0]).empty?
          model ||= declared
        elsif !namespace.empty? || !(single(root, "modelVersion") || single(root, "artifactId"))
          raise Error, "Expected a Maven POM."
        end
        @maven4 = model == "4.1.0"
        if (element = single(root, "parent"))
          parent = track(coordinates(element), "parent").merge("packaging" => nil,
            "relative_path" => text(element, "relativePath"), "relative_path_declared" => !single(element, "relativePath").nil?)
          @limitations << "Parent coordinates are recorded as spelled; the parent POM was not read and inheritance was not applied."
        end
        project = track(coordinates(root).merge("packaging" => text(root, "packaging")), "project", parent: !!parent)
        properties = (single(root, "properties")&.element_children || []).map do |prop|
          link = url(text(prop))
          key = [prop.namespace&.prefix, prop.name].compact.join(":")
          { "name" => key, "value" => link["url"], "value_credentials_redacted" => link["url_credentials_redacted"] }
        end
        @limitations << "Maven 4 can infer omitted parent coordinates and, in model version 4.1.0, omitted dependency and managed dependency group IDs and versions from the local project tree; that inference was not applied." if @maven4
        @limitations << "Declared repositories are recorded as unread; they were not contacted." if single(root, "repositories")
        @limitations << "POM profiles are present and were not activated; profile-scoped declarations remain unread." if single(root, "profiles")
        @limitations << "Packaging was not declared; Maven would default to jar, but that default was not applied." unless project["packaging"]
        {
          "format" => "maven-pom", "coordinates" => project, "parent" => parent, "properties" => properties,
          "dependency_management" => pom_rows(single(root, "dependencyManagement"), true),
          "dependencies" => pom_rows(root, false), "gradle" => nil
        }
      end

      def pom_rows(parent, managed)
        children(single(parent, "dependencies"), "dependency").each_with_index.map do |node, index|
          charge("dependency_rows")
          row = coordinates(node)
          scope, type, optional = %w[scope type optional].map { |name| text(node, name) }
          exclusions = children(single(node, "exclusions"), "exclusion").map do |excluded|
            charge("exclusions")
            { "group_id" => text(excluded, "groupId"), "artifact_id" => text(excluded, "artifactId") }
          end
          row.merge!("version_kind" => version_kind(row["version"]), "gradle_version" => nil, "scope" => scope,
            "type" => type, "optional" => boolean(optional), "optional_spelling" => optional, "classifier" => text(node, "classifier"),
            "exclusions" => exclusions, "origin" => managed ? "dependencyManagement" : "dependencies",
            "variant" => nil, "bom_import" => managed && ((type == "pom" && scope == "import") || (@maven4 && type == "bom")),
            "platform" => false)
          track(row, managed ? "dependency_management" : "dependency", index)
        end
      end

      def field(object, key, type = String, default = nil)
        return default unless object.key?(key)
        value = object[key]
        raise Error, "Invalid Gradle #{key}." unless value.is_a?(type)
        return nil if type == String && (key == "name" ? value.empty? : value.strip.empty?)
        value
      end

      def objects(object, key)
        list = field(object, key, Array, [])
        raise Error, "Expected a list of Gradle #{key} objects." unless list.all?(Hash)
        list
      end

      def gradle_identity(object)
        { "group_id" => field(object, "group"), "artifact_id" => field(object, "module") }
      end

      def gradle(doc)
        version = field(doc, "formatVersion")
        raise Error, "Expected Gradle formatVersion first." unless version && doc.keys.first == "formatVersion"
        component = field(doc, "component", Hash, {})
        raise Error, "Unrecognized Gradle version." if version != "1.1" && !doc.key?("component") && !doc.key?("variants")
        @limitations << "Gradle variant attributes other than category and usage are not decoded."
        @limitations << "available-at coordinates are recorded as spelled; the named module file was not fetched."
        @limitations << "Recognized fields in this unfamiliar format version were interpreted using Gradle module metadata 1.1. Version-specific declarations may be unreported." if version != "1.1"
        project = track(gradle_identity(component).merge("version" => field(component, "version"), "packaging" => nil), "project")
        tool = field(field(doc, "createdBy", Hash, {}), "gradle", Hash, {})
        info = { "format_version" => version, "created_by_gradle" => field(tool, "version") }
        if doc.key?("component")
          if component["url"].is_a?(String)
            info["component_metadata"] = url(component["url"])
          elsif !component.key?("url")
            info["component_metadata"] = nil
          else
            @limitations << "Gradle component.url is not a string. The component metadata location is unknown."
          end
        end
        dependencies, constraints, names = [], [], {}
        info["variants"] = objects(doc, "variants").map do |variant|
          charge("variants")
          name = field(variant, "name")
          raise Error, "Duplicate Gradle variant." if name && names.key?(name)
          names[name] = true
          attrs = field(variant, "attributes", Hash, {})
          category = field(attrs, "org.gradle.category")
          platform = %w[platform enforced-platform].include?(category)
          available = field(variant, "available-at", Hash)
          location = available && gradle_identity(available).merge("version" => field(available, "version")).merge(url(field(available, "url")))
          deps = objects(variant, "dependencies")
          managed = objects(variant, "dependencyConstraints")
          charge("repeated_variant_name_chars", name.to_s.encode("UTF-16LE").bytesize / 2 * (deps.size + managed.size))
          deps.each { |d| dependencies << gradle_row(d, name, platform, false, dependencies.size + constraints.size) }
          managed.each { |d| constraints << gradle_row(d, name, platform, true, dependencies.size + constraints.size) }
          { "name" => name, "category" => category, "usage" => field(attrs, "org.gradle.usage"),
            "available_at" => location, "dependency_count" => deps.size, "constraint_count" => managed.size }
        end
        { "format" => "gradle-module", "parent" => nil, "coordinates" => project, "properties" => [],
          "dependencies" => dependencies, "dependency_management" => constraints, "gradle" => info }
      end

      def gradle_row(item, variant, platform, constraint, index)
        charge("dependency_rows")
        requested = item.fetch("version", {})
        requested = { "requires" => requested } if requested.is_a?(String)
        raise Error, "Invalid Gradle version." unless requested.is_a?(Hash)
        rich = %w[requires strictly prefers].to_h { |key| [key, field(requested, key)] }
        version = rich.values.compact.first
        rejects = field(requested, "rejects", Array, [])
        charge("rejected_versions", rejects.size)
        raise Error, "Invalid Gradle version rejection." unless rejects.all? { |v| v.is_a?(String) && !v.strip.empty? }
        rich["rejects"] = rejects
        excludes = objects(item, "excludes")
        charge("exclusions", excludes.size)
        selector = constraint ? {} : field(field(item, "thirdPartyCompatibility", Hash, {}), "artifactSelector", Hash, {})
        category = field(field(item, "attributes", Hash, {}), "org.gradle.category")
        row = gradle_identity(item).merge(
          "version" => version, "version_kind" => version_kind(version, gradle: true), "gradle_version" => rich,
          "scope" => nil, "type" => field(selector, "type"), "classifier" => field(selector, "classifier"),
          "optional" => nil, "optional_spelling" => nil, "exclusions" => excludes.map { |x| gradle_identity(x) },
          "origin" => constraint ? "variant-constraints" : "variant-dependencies",
          "variant" => variant, "platform" => platform, "bom_import" => false
        )
        row["requested_category"] = category if category
        track(row, "variant", index)
      end
    end
  end
end
