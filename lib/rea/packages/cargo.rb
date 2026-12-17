module Rea
  module Packages
    class Cargo < Reader
      NAME = "REA offline Cargo manifest inventory"
      FILE_BYTES = [32 << 20, 32 << 20].freeze
      TABLES = %w[dependencies dev-dependencies dev_dependencies build-dependencies build_dependencies].freeze
      LIMITATIONS = [
        "Only the supplied Cargo.toml is read; workspace member manifests and Cargo.lock are not.",
        "Declared requirements are inventoried as written and never resolved against a registry.",
        "Target conditions are recorded as declared and are not evaluated for this host.",
        "Dependency aliases keep the manifest key and the package name apart; neither is verified.",
        "A `workspace = true` declaration records inheritance without reading the parent workspace.",
        "`[patch]` and `[replace]` source overrides are not inventoried; their presence makes source coverage partial."
      ].freeze

      def parse(bytes)
        require "tomlrb"
        @predicate = "rea.cargo-manifest-inventory"
        @args = { "format" => "cargo-toml", "max_file_bytes" => FILE_BYTES.first }.merge(@args)
        raise Error, "Expected cargo-toml format." unless @args["format"] == "cargo-toml"
        bytes.force_encoding("UTF-8")
        raise Error, "Invalid TOML text." unless bytes.valid_encoding? && !bytes.include?("\0")
        doc = Tomlrb.parse(bytes)
        key = !doc.key?("package") && doc.key?("project") ? "project" : "package"
        package, workspace = doc.values_at(key, "workspace")
        unless (package || workspace) && [package, workspace].compact.all?(Hash)
          raise Error, "Expected a Cargo package or workspace table."
        end
        @diagnostics, @dependencies, @tables = [], [], []
        @remaining = 32 << 20
        @sha = @artifact.fetch("sha256")
        @legacy = :supported
        space = workspace || {}
        members, excludes = %w[members exclude].map do |field|
          value = space.fetch(field, [])
          diagnostic("invalid-manifest-form", "/workspace/#{field}", "workspace.#{field} is not an array of strings.") unless strings(value)
          strings(value) || []
        end
        reserve(members, excludes)
        tables(doc)
        table(doc, "target", "/target").each do |target, fields|
          if fields.is_a?(Hash)
            tables(fields, target)
          else
            diagnostic("invalid-dependency-table", "/target/#{escape(target)}", "Target \"#{target}\" is not a table.")
          end
        end
        @tables << [table(space, "dependencies", "/workspace/dependencies"), "/workspace/dependencies", nil, "workspace"]
        packages = package ? [package_info(package, key, !workspace.nil?)] : []
        @tables.each do |fields, pointer, target, owner|
          fields.each { |name, value| dependency(name, value, pointer, target, owner) }
        end
        features = table(doc, "features", "/features").filter_map do |name, enables|
          pointer = "/features/#{escape(name)}"
          unless strings(enables)
            diagnostic("invalid-feature-table", pointer, "Feature \"#{name}\" is not an array of strings.")
            next
          end
          reserve(name, pointer, enables)
          { "name" => name, "enables" => enables, "source_pointer" => pointer }
        end
        %w[patch replace].each do |name|
          next unless doc.key?(name)
          diagnostic("unsupported-manifest-form", "/#{name}", "[#{name}] overrides dependency sources and is not inventoried; source coverage is partial.")
        end
        resolver = string(space["resolver"]) || string(package&.[]("resolver"))
        { "manifest_id" => "cargo_manifest_#{@sha}", "format" => "cargo-toml",
          "workspace" => { "members" => members, "excludes" => excludes, "resolver" => resolver },
          "packages" => packages, "dependencies" => @dependencies, "features" => features, "diagnostics" => @diagnostics,
          "summary" => summary(packages.size),
          "source_coverage" => { "scope" => "single-manifest-declarations", "status" => @diagnostics.empty? ? "complete-within-scope" : "partial",
            "lockfile" => "not-read", "resolution" => "not-attempted", "workspace_member_manifests" => "not-read",
            "build_scripts" => "not-executed", "duplicate_toml_tables" => "rejected" } }
      rescue Tomlrb::ParseError, ArgumentError, SystemStackError
        raise Error, "Invalid Cargo TOML."
      end

      private

      def strings(value) = value.is_a?(Array) && value.all?(String) ? value : nil
      def identity(type, *parts) = "cargo_#{type}_#{Evidence.digest(parts)}"

      def reserve(*values)
        values.flatten.compact.each do |value|
          @remaining -= value.encode("UTF-16LE").bytesize
          raise Error, "Cargo declarations exceed 32 MiB." if @remaining.negative?
        end
      end

      def diagnostic(code, pointer, message)
        reserve(pointer, message)
        @diagnostics << { "diagnostic_id" => identity("diagnostic", @sha, pointer, code), "code" => code,
                          "source_pointer" => pointer, "message" => message }
      end

      def table(parent, name, path)
        value = parent.fetch(name, {})
        return value if value.is_a?(Hash)
        message = path == "/workspace/dependencies" ? "workspace.dependencies is not a table." : "[#{path[1..]}] is present but is not a table."
        diagnostic(name == "features" ? "invalid-feature-table" : "invalid-dependency-table", path, message)
        {}
      end

      def tables(doc, target = nil)
        prefix = target ? "/target/#{escape(target)}/" : "/"
        TABLES.each do |name|
          next unless doc.key?(name)
          pointer = prefix + name
          @tables << [table(doc, name, pointer), pointer, target, "package"]
        end
      end

      def package_info(package, key, root)
        name = string(package["name"]) || raise(Error, "Missing Cargo package name.")
        info = { "name" => name, "package_id" => identity("package", @sha, name), "source_pointer" => "/#{key}", "is_workspace_root" => root }
        %w[version edition rust-version].each do |field|
          raw = package[field]
          value = raw.is_a?(Hash) && raw["workspace"] == true ? "inherited" : string(raw)
          if package.key?(field) && !value
            diagnostic("invalid-package-table", "/#{key}/#{field}", "[#{key}].#{field} is neither a string nor a `workspace = true` inheritance.")
          end
          info[field.tr("-", "_")] = value
        end
        edition = info["edition"]
        if package.key?("edition") && !%w[2015 2018 2021].include?(edition)
          @legacy = edition&.match?(/\A\d{4}\z/) && edition.to_i >= 2024 ? :unsupported : :unknown
          if key == "project"
            raise Error, "Use [package] for edition 2024 or later." if @legacy == :unsupported
            diagnostic("invalid-package-table", "/project", "[project] support is unknown because the package edition could not be established.")
          end
        end
        reserve(*info.values_at("name", "version", "edition", "rust_version"))
        info
      end

      def dependency(key, raw, prefix, target, owner)
        pointer = "#{prefix}/#{escape(key)}"
        declaration = raw.is_a?(String) ? { "version" => raw } : raw
        invalid = !declaration.is_a?(Hash)
        declaration = {} if invalid
        version = string(declaration["version"])
        registry = url(string(declaration["registry"]))["url"]
        source, detail = if invalid
          diagnostic("invalid-dependency-declaration", pointer, "Dependency \"#{key}\" is neither a version requirement string nor a table.")
          ["unknown", nil]
        elsif declaration["workspace"] == true
          ["workspace", nil]
        elsif string(declaration["path"])
          ["path", declaration["path"]]
        elsif string(declaration["git"])
          rev = %w[rev tag branch].filter_map { |k| "#{k}=#{declaration[k]}" if string(declaration[k]) }
          ["git", [url(declaration["git"])["url"], *rev].compact.join(" ")]
        elsif version
          ["registry", registry]
        else
          diagnostic("invalid-dependency-declaration", pointer, "Dependency \"#{key}\" declares no version, path, git or workspace source.")
          return
        end
        legacy = owner == "package" ? @legacy : :supported
        defaults = source == "workspace" ? nil : true
        defaults = legacy == :supported ? declaration["default_features"] : nil if declaration.key?("default_features")
        defaults = declaration.fetch("default-features", defaults)
        package = string(declaration["package"])
        features = strings(declaration["features"]) || []
        reserve(pointer, target, package, key, detail, registry, version, features)
        @dependencies << { "dependency_id" => identity("dependency", @sha, pointer, key),
          "dependency_key" => identity("dependency_key", key, prefix), "name" => package || key, "alias" => package && key,
          "requirement" => version, "source" => source, "source_detail" => detail, "registry" => registry,
          "declared_by" => owner, "optional" => declaration["optional"] == true, "default_features" => [true, false].include?(defaults) ? defaults : nil,
          "features" => features, "target" => target, "source_pointer" => pointer }
        errors = problems(declaration, legacy)
        diagnostic("invalid-dependency-declaration", pointer, "Dependency \"#{key}\" declares #{errors.join("; ")}.") if errors.any?
      end

      def problems(row, legacy)
        errors = %w[optional default-features default_features].filter_map do |name|
          "#{name} is not a boolean" if row.key?(name) && ![true, false].include?(row[name])
        end
        if row.key?("default_features")
          errors << "default_features is unsupported in edition 2024 or later" if legacy == :unsupported
          errors << "default_features support is unknown because the package edition is inherited or unreadable" if legacy == :unknown
        end
        errors << "features is not an array of strings" if row.key?("features") && !strings(row["features"])
        %w[package registry rev tag branch].each { |k| errors << "#{k} is not a string" if row.key?(k) && !string(row[k]) }
        errors << "path and git are both declared" if string(row["path"]) && string(row["git"])
        errors
      end

      def summary(package_count)
        counts = @dependencies.map { |d| d["source"] }.tally
        { "packages" => package_count, "dependencies" => @dependencies.size, "diagnostics" => @diagnostics.size,
          "workspace_dependencies" => @dependencies.count { |d| d["declared_by"] == "workspace" },
          "inherited_dependencies" => counts.fetch("workspace", 0), "git_dependencies" => counts.fetch("git", 0),
          "path_dependencies" => counts.fetch("path", 0), "target_dependencies" => @dependencies.count { |d| d["target"] } }
      end
    end
  end
end
