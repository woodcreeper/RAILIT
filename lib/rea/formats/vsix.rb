module Rea
  module Formats
    class Vsix < Package
      NAME = "REA VS Code vsix reader"
      LIMITATIONS = [
        "This workflow reads the .vsix ZIP, extension.vsixmanifest and extension/package.json without installing, executing, or contacting a marketplace.",
        "Member kinds are derived from ZIP names and, for hashed members, from leading magic bytes; they are not a runtime load inventory.",
        "Signature files are reported as present or absent; this workflow does not verify signatures.",
        "Directory ZIP markers are omitted from contents; only file members are listed."
      ].freeze
      INTERESTING = %w[native_addon wasm executable shell_script nested_archive].freeze
      KINDS = (%w[vsixmanifest package_json content_types opc signature javascript unknown] + INTERESTING).freeze
      NODE_SUFFIXES = ["", ".js", ".json", ".node"].freeze
      INDEX_SUFFIXES = %w[/index.js /index.json /index.node].freeze
      CATALOG = "extension/package.nls.json"

      def parse(bytes)
        @examined = 0
        @remaining = [bytes.size * 500, 256 << 20].max
        contents = inventory(bytes) do |path|
          outside = path.start_with?("/") || path.match?(%r{\A[a-zA-Z]:(/|$)}) || path.split("/").include?("..")
          @limitations << "ZIP member #{JSON.generate(path)} leaves the package root and was not extracted." if outside
          { "kind" => path_kind(path.downcase), "traverses" => outside }
        end
        @folded = @entries.keys.group_by(&:downcase)
        @folded.each_value do |names|
          next if names.one?
          @limitations << "ZIP members #{names.map { |name| JSON.generate(name) }.join(", ")} differ only in case; each was inventoried as its own member."
        end
        %w[extension.vsixmanifest extension/package.json].each do |path|
          next if @entries.key?(path)
          @folded.fetch(path, []).each do |name|
            @limitations << "ZIP member #{JSON.generate(name)} matches #{JSON.generate(path)} only when case is ignored; it was not used as the manifest, as a case-sensitive file system would not load it."
          end
        end
        manifest, xml_data = manifest_bytes("extension.vsixmanifest")
        identity, props, assets = manifest_xml(xml_data)
        description, json_data = manifest_bytes("extension/package.json")
        pkg = object_json(json_data, "extension/package.json")
        package_identity = pkg && %w[name publisher version].to_h { |k| [k, string(pkg[k])] }
        meta = pkg || {}
        kinds = ids(meta["extensionKind"])
        events = literals(meta["activationEvents"]).map { |e| { "event" => e, "eager" => ["*", "onStartupFinished"].include?(e) } }
        caps = object(meta["capabilities"])
        contributions = contributes(object(meta["contributes"]))
        interesting = contents.filter_map { |file| member_report(file) }
        counts = contents.map { |row| row["kind"] }.tally(KINDS.to_h { |key| [key, 0] })
        entry_points = { "main" => entry(meta["main"]), "browser" => entry(meta["browser"], browser: true) }
        {
          "vsix_identity" => identity, "package_identity" => package_identity,
          "identity_disagreements" => disagreements(identity, package_identity),
          "engine" => compare(props&.fetch("Engine", nil), string(object(meta["engines"])["vscode"])),
          "target_platform" => identity&.fetch("target_platform"), "entry_points" => entry_points,
          "activation_events" => events, "contributes" => contributions,
          "extension_dependencies" => compare(props && ids(props["ExtensionDependencies"]), pkg && ids(pkg["extensionDependencies"])),
          "extension_pack" => compare(props && ids(props["ExtensionPack"]), pkg && ids(pkg["extensionPack"])),
          "extension_kind" => kinds.any? ? kinds : ids(props&.fetch("ExtensionKind", nil)),
          "capabilities" => { "untrusted_workspaces" => capability(caps["untrustedWorkspaces"]),
                              "virtual_workspaces" => capability(caps["virtualWorkspaces"]) },
          "enabled_api_proposals" => literals(meta["enabledApiProposals"]), "assets" => assets || [],
          "signatures" => { "p7s" => @folded.key?("extension.signature.p7s"), "manifest" => @folded.key?(".signature.manifest") },
          "contents" => contents, "member_kind_counts" => counts, "interesting_members" => interesting, "duplicate_paths" => [],
          "vsixmanifest" => manifest, "package_json" => description, "limitations" => @limitations,
          "coverage" => { "status" => "complete", "entries" => contents.size, "examined_manifest_bytes" => @examined }
        }
      end

      private

      def object(value) = value.is_a?(Hash) ? value : {}

      def string(value)
        clean(value) if value.is_a?(String)
      end

      def literals(value)
        Array(value).grep(String).reject(&:empty?).uniq
      end

      def ids(value)
        literals(value.is_a?(String) ? value.split(",") : value).filter_map { |s| clean(s) }.uniq
      end

      def capability(value)
        item = value.is_a?(Hash) ? value : { "supported" => value }
        raw = item["supported"]
        supported = [true, false].include?(raw) ? raw.to_s : string(raw)
        description = string(item["description"])
        { "supported" => supported, "description" => description } if supported || description
      end

      def compare(left, right)
        { "vsixmanifest" => left, "package_json" => right, "disagreement" => !!(left && right && Array(left).sort != Array(right).sort) }
      end

      def disagreements(left, pkg)
        return [] unless left && pkg
        expected = pkg["name"] && [pkg["publisher"], pkg["name"]].compact.join(".")
        right = pkg.merge("id" => expected)
        %w[id publisher version].filter_map do |key|
          next if !left[key] || !right[key] || left[key] == right[key] || (key == "id" && left[key] == pkg["name"])
          { "field" => key, "vsixmanifest" => left[key], "package_json" => right[key] }
        end
      end

      def manifest_bytes(path)
        if !@entries.key?(path)
          @limitations << "No #{path} was selected."
          return
        elsif @entries[path].encrypted?
          @limitations << "Selected #{path} is encrypted and was not extracted."
        else
          data = read_member(path, "max_manifest_bytes")
          @examined += data.bytesize
        end
        [{ "path" => path, "bytes" => data&.bytesize }, data]
      end

      def object_json(data, path)
        return unless data
        json = JSON.parse(data.delete_prefix("\xef\xbb\xbf".b), allow_duplicate_key: true,
          allow_comments: path == CATALOG, allow_trailing_comma: path == CATALOG)
        return json if json.is_a?(Hash)
        raise JSON::ParserError
      rescue JSON::ParserError
        @limitations << case path
        when CATALOG then "Could not parse default command titles from #{path}: invalid JSONC."
        when "extension/package.json" then "The selected #{path} is not well-formed JSON."
        else "Member #{JSON.generate(path)} is not a JSON object, so the directory main does not resolve; its index files were not used."
        end
        nil
      end

      def manifest_xml(data)
        return unless data
        root = xml(data, "The selected extension.vsixmanifest")
        return unless root
        if root.name != "PackageManifest"
          @limitations << "The selected extension.vsixmanifest root element is not PackageManifest."
          return
        end
        meta = children(root, "Metadata").first
        id = children(meta, "Identity").first
        fields = { "id" => "Id", "publisher" => "Publisher", "version" => "Version", "target_platform" => "TargetPlatform" }
        identity = fields.transform_values { |key| clean(id&.[](key)) }
        identity["display_name"] = direct_text(children(meta, "DisplayName").first)
        identity["description"] = direct_text(children(meta, "Description").first)
        props = {}
        children(children(meta, "Properties").first, "Property").each do |item|
          key = clean(item["Id"])
          props[key.delete_prefix("Microsoft.VisualStudio.Code.")] ||= clean(item["Value"]) if key&.start_with?("Microsoft.VisualStudio.Code.")
        end
        assets = children(children(root, "Assets").first, "Asset").map do |item|
          path = clean(item["Path"])
          present = path && @folded.key?(path.downcase.tr("\\", "/").sub(%r{\A(?:\./)+}, ""))
          { "type" => clean(item["Type"]), "path" => path, "present" => present }
        end
        [id || identity.values.any? ? identity : nil, props, assets]
      end

      def contributes(contributions)
        @limitations << "extension/package.json contributes has an empty key; it is not listed in contributes.keys." if contributions.key?("")
        raw = contributions["commands"]
        list = raw.is_a?(Hash) ? [raw] : raw.is_a?(Array) ? raw : []
        commands = list.first(32).map do |item|
          row = object(item)
          command = row["command"]
          command = nil unless command.is_a?(String) && !command.empty?
          { "command" => command, "title" => string(row["title"]) ? row["title"] : nil }
        end
        localize(commands) if @entries.key?(CATALOG) && commands.any? { |c| c["title"]&.match?(/\A%.+%\z/) }
        keys = contributions.filter_map do |key, value|
          next if key.empty?
          n = value.is_a?(Array) || value.is_a?(Hash) ? value.size : 1
          { "name" => key, "count" => key == "commands" ? list.size : n }
        end
        { "keys" => keys, "commands" => commands, "commands_total" => list.size, "commands_omitted" => list.size - commands.size }
      end

      def localize(commands)
        maximum = remaining = @limits["max_manifest_bytes"]
        if @entries[CATALOG].size > maximum
          @limitations << "Could not read default command titles from #{CATALOG}: Selected #{CATALOG} exceeds the #{maximum}-byte budget."
          return
        end
        _, bytes = manifest_bytes(CATALOG)
        titles = object_json(bytes, CATALOG) || {}
        skipped = false
        commands.each do |cmd|
          key = cmd["title"]&.match(/\A%(.+)%\z/)&.[](1)
          title = titles[key]
          title = title["message"] if title.is_a?(Hash)
          next unless string(title)
          size = JSON.generate(title).bytesize
          if size > remaining
            skipped = true
          else
            cmd["default_title"] = title
            remaining -= size
          end
        end
        @limitations << "Some default command titles exceed the #{maximum}-byte manifest budget for delivered title text." if skipped
      end

      def entry(raw, browser: false)
        return unless raw.is_a?(String) && !raw.empty?
        relative = raw.sub(%r{\A/+}, "")
        absent = { "path" => "extension/#{relative}", "present" => false }
        path = extension_path(relative)
        return absent unless path
        absent["path"] = path
        if browser
          candidates = [File.extname(path).empty? ? path + ".js" : path]
        else
          candidates = raw.end_with?("/", "/.", "/..") ? [] : NODE_SUFFIXES.map { |s| path + s }
          nested = "#{path}/package.json"
          if @entries.key?(nested) && candidates.none? { |p| @entries.key?(p) }
            if @entries[nested].size > @limits["max_manifest_bytes"]
              @limitations << "Member #{JSON.generate(nested)} exceeds the #{@limits["max_manifest_bytes"]}-byte manifest budget and was not read, so the directory main is unresolved; its index files were not used."
              return absent
            end
            _, bytes = manifest_bytes(nested)
            local = object_json(bytes, nested)
            return absent unless local
            main = local["main"]
            if main.is_a?(String) && !main.empty? && !main.start_with?("/") && (base = extension_path(main, path))
              suffixes = base == "extension" ? INDEX_SUFFIXES : NODE_SUFFIXES + INDEX_SUFFIXES
              candidates.concat(suffixes.map { |s| base + s })
            end
          end
          candidates.concat(INDEX_SUFFIXES.map { |s| path + s })
        end
        match = candidates.find { |p| @entries.key?(p) }
        return { "path" => match, "present" => true } if match
        if (other = candidates.find { |p| @folded.key?(p.downcase) })
          member = @folded.fetch(other.downcase).last
          @limitations << "Entry point #{JSON.generate(path)} matches member #{JSON.generate(member)} only when case is ignored; it is reported absent, as a case-sensitive file system would not load it."
        end
        absent
      end

      def extension_path(relative, base = "extension")
        return if relative.include?("\0")
        parts = base.split("/")
        relative.split("/").each do |segment|
          next if segment.empty? || segment == "."
          return if segment == ".." && parts.one?
          segment == ".." ? parts.pop : parts.push(segment)
        end
        parts.join("/")
      end

      def path_kind(path)
        case path
        when "[content_types].xml" then "content_types"
        when "extension.vsixmanifest" then "vsixmanifest"
        when "extension/package.json" then "package_json"
        when %r{(?:\A|/)(?:extension\.signature\.p7s|\.signature\.manifest)\z} then "signature"
        when %r{\A_rels/|\.rels\z} then "opc"
        when /\.node\z/ then "native_addon"
        when /\.wasm\z/ then "wasm"
        when /\.(?:sh|bash|ps1|cmd|bat)\z/ then "shell_script"
        when /\.(?:exe|com|dll|dylib|so(?:\.\d+)*)\z/ then "executable"
        when /\.(?:zip|vsix|nupkg|jar|war|ear|tar|gz|tgz|7z|rar)\z/ then "nested_archive"
        when /\.[cm]?js\z/ then "javascript"
        else "unknown"
        end
      end

      def magic(bytes)
        return unless bytes
        return "shell_script" if bytes.start_with?("#!")
        return if bytes.size < 4
        return "wasm" if bytes.start_with?("\0asm")
        return "executable" if bytes.start_with?("MZ", "\x7fELF") || [0xfeedface, 0xfeedfacf, 0xcefaedfe, 0xcffaedfe, 0xcafebabe, 0xbebafeca].include?(bytes.unpack1("N"))
        "nested_archive" if bytes.start_with?("PK\x03", "PK\x05", "PK\x07", "\x1f\x8b".b, "7z\xbc\xaf".b)
      end

      def member_report(row)
        path, kind, size = row.values_at("path", "kind", "uncompressed_size")
        executable = kind == "unknown" && !@entries[path].symlink? && @entries[path].unix_perms&.anybits?(0o111)
        return unless executable || INTERESTING.include?(kind)
        if row["encrypted"]
          @limitations << "Member #{JSON.generate(path)} is encrypted and was not hashed."
        elsif size > @limits["max_member_bytes"]
          @limitations << "Member #{JSON.generate(path)} exceeds the #{@limits["max_member_bytes"]}-byte hash budget and was listed without a digest."
        elsif size > @remaining
          @limitations << "Insufficient package expansion budget for #{JSON.generate(path)}."
        elsif !row["traverses"]
          bytes = read_member(path, "max_member_bytes")
          @remaining -= size
        end
        detected = magic(bytes)
        kind = row["kind"] = detected || "executable" if executable
        observed = kind == detected || (kind == "native_addon" && detected == "executable")
        { "path" => path, "kind" => kind, "bytes" => size, "sha256" => bytes && Digest::SHA256.hexdigest(bytes),
          "classification" => observed ? "observed" : "inferred" }
      end
    end
  end
end
