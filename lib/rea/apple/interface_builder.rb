module Rea
  module Apple
    class InterfaceBuilder
      LIMITATIONS = [
        "The graph reflects recognized Interface Builder archive fields and connections; omitted private or unrecognized archive fields remain unknown.",
        "A target-action selector is an Interface Builder observation and does not prove that the binary contains a matching implementation.",
        "Decoded constraints, runtime visibility, dynamic UI creation, and pixel geometry are not inferred from these archives.",
        "Compiled Interface Builder archives are private serialized object graphs. The decoder reports only recognized keyed-archive objects and connections; unrecognized object classes and fields remain unknown."
      ].freeze
      KINDS = { "constraint" => /constraint/i, "layout_guide" => /layoutguide/i, "resource" => /image|color|font/i,
        "placeholder" => /placeholder|firstresponder|uiproxyobject/i, "external_object" => /external/i,
        "view_controller" => /(?:view|window)controller/i, "control" => /button|control|textfield|slider|menuitem/i,
        "view" => /view|window|cell/i }.freeze
      CONNECTION = /\A(?:UIRuntime\w*Connection|NS\w*Connector)\z/
      CHILDREN = /(?:subviews|contentview|childviewcontrollers|children|views)\z/i

      def initialize(bundle, args)
        @bundle = bundle
        @max_documents = Apple.limit(args, "max_documents", 64, 64)
        @max_objects = Apple.limit(args, "max_objects", 20_000, 20_000)
        @max_connections = Apple.limit(args, "max_connections", 40_000, 40_000)
        @nodes, @edges, @documents, @coverage = {}, [], [], []
        @limits = LIMITATIONS.dup
        @remaining = 32 << 20
        @expanded = 16 << 20
        @omitted = 0
      end

      def read
        names = @bundle.files.grep(/\.nib\z/i)
        selected = names.first(@max_documents)
        selected.each do |name|
          bytes = Rea.read(@bundle.file(name), limit: Plist::MAX_INPUT)
          admit(bytes.size)
          begin
            archive = KeyedArchive.new(bytes)
          rescue Error => e
            @limits << "#{name} could not be decoded as a keyed plist. #{e.message}"
            next
          end
          document(name, archive)
        end
        missing = names.size - @documents.size
        cause = if @documents.size < selected.size then "one_or_more_archives_invalid"
        elsif missing.positive? then "document_limit_reached"
        elsif @bundle.links.positive? then "source_traversal_unknown"
        end
        coverage("graph_nodes", @nodes.size, @omitted, "max_objects_reached") if @omitted.positive?
        %w[archive_decode archive_object_decode].each { |facet| coverage(facet, selected.size, missing, cause) }
        provider = Inventory::PROVIDER.slice("id", "version").merge("tool_version" => "rea-interface-builder/1")
        { "documents" => @documents, "limitations" => @limits, "graph" => { "target_sha256" => nil,
          "provider" => provider, "nodes" => @nodes.values, "edges" => @edges, "coverage" => @coverage,
          "truncated" => @omitted.positive? || missing.positive? || @connections_truncated == true } }
      end

      private

      def admit(size)
        @remaining -= size
        raise Error, "Interface Builder graph exceeds 32 MiB." if @remaining.negative?
      end

      def coverage(facet, examined, omitted = 0, reason = nil)
        status = if !reason then "complete"
        elsif reason.end_with?("_not_decoded") then "unsupported"
        else "partial"
        end
        @coverage << { "facet" => facet, "status" => status, "examined" => examined, "omitted" => omitted, "reason" => reason }
      end

      def document(name, archive)
        @name, @archive = name, archive
        @prefix = "ib:#{JSON.generate(name)}:"
        root = @prefix + "root"
        type = name.downcase.include?(".storyboardc/") ? "storyboard_scene" : "nib"
        node(root, type == "nib" ? "scene" : "storyboard", name, { "document_kind" => type }, "compiled document")
        classes, links = {}, []
        objects = retained = 0
        archive.objects.each_with_index do |item, id|
          next unless item.is_a?(Hash)
          classes[item["$classname"]] = true if item["$classname"].is_a?(String)
          next unless id.positive? && item.key?("$class")
          objects += 1
          archived = checked(archive.class_name(id))
          attributes = resolve(item)
          if archived&.match?(CONNECTION)
            links << [id, archived, item, attributes]
          end
          klass = case archived
          when "NSClassSwapper", "NSCustomObject", "NSCustomResource" then first(attributes["NSClassName"], archived)
          when "UIClassSwapper" then first(attributes["UIClassName"], archived)
          else archived
          end
          attributes["interface_builder_archived_class_name"] = archived if klass != archived
          attributes["$class"] = item["$class"] unless klass
          label = first(*attributes.values_at("label", "title", "identifier", "accessibilityLabel"), klass, "object #{id}")
          attributes = attributes.merge("interface_builder_object_id" => id.to_s, "class_name" => klass)
          kind = object_kind(klass, item)
          retained += 1 if node(object_id_for(id), kind, label, attributes, "object #{id}")
        end
        reason = hierarchy(root, archive.roots.fetch("UINibTopLevelObjectsKey", archive.roots["root"]))
        omitted = links.size - [links.size, @max_connections].min
        @connections_truncated = true if omitted.positive?
        connected = links.first(@max_connections).each_with_index.count { |link, index| connection(*link, index) }
        connection_reason = if omitted.positive? then "connection_limit_reached"
        elsif connected < links.size then "connection_unresolved"
        end
        @documents << { "relative_path" => name, "archive_sha256" => archive.sha, "document_kind" => type,
          "object_count" => objects, "connection_count" => links.size, "hierarchy_complete" => reason.nil? }
        coverage("objects:#{name}", retained, objects - retained, retained < objects ? "object_limit_reached" : nil)
        coverage("connections:#{name}", connected, links.size - connected, connection_reason)
        coverage("hierarchy:#{name}", @hierarchy_count, @missing, reason)
        coverage("classes:#{name}", classes.size, 0, classes.empty? ? "archive_class_table_not_decoded" : nil)
      end

      def object_kind(name, item)
        return "unknown" unless name && !name.match?(CONNECTION)
        descriptor = @archive.uid(item["$class"])
        fields = @archive.objects[descriptor] if descriptor
        bases = fields["$classes"] if fields.is_a?(Hash)
        if bases.is_a?(Array)
          return "view_controller" if bases.intersect?(%w[UIViewController NSViewController NSWindowController])
          return "control" if bases.intersect?(%w[UIControl NSControl])
          return "view" if bases.intersect?(%w[UIView NSView UIWindow NSWindow])
        end
        KINDS.each { |key, pattern| return key if pattern.match?(name) }
        "unknown"
      end

      def resolve(value)
        if (uid = @archive.uid(value))
          return if uid.zero?
          target = @archive.objects[uid]
          return checked(target) unless target.is_a?(Hash) || target.is_a?(Array)
          klass = checked(@archive.class_name(uid))
          return checked(target["NS.string"]) if %w[NSString NSMutableString].include?(klass) && target["NS.string"].is_a?(String)
          { "archiveUID" => uid, "className" => klass }
        elsif value.is_a?(Array)
          value.map { |child| resolve(child) }
        elsif value.is_a?(Hash)
          value.except("$class").transform_values { |child| resolve(child) }
        else value
        end
      end

      def checked(value)
        @expanded -= value.bytesize if value.is_a?(String)
        raise Error, "Expanded Interface Builder text exceeds 16 MiB." if @expanded.negative?
        value
      end

      def hierarchy(root, value)
        pending, visited = [[root, value]], {}
        @hierarchy_count = @missing = 0
        until pending.empty?
          parent, item = pending.pop
          uid = @archive.uid(item)
          if uid
            next if uid.zero? || visited[uid]
            visited[uid] = true
            item = @archive.objects[uid]
            @missing += 1 if item.nil?
            item = item["NS.objects"] if %w[NSArray NSMutableArray].include?(@archive.class_name(uid))
          end
          if item.is_a?(Array)
            item.reverse_each { |child| pending << [parent, child] }
          elsif item.is_a?(Hash)
            if uid
              child = object_id_for(uid)
              edge(key("hierarchy", parent, child), parent, child, "contains", "hierarchy #{uid}")
              parent = child
              @hierarchy_count += 1
            else
              @missing += 1
            end
            item.keys.reverse_each { |k| pending << [parent, item[k]] if k.match?(CHILDREN) }
          end
        end
        return "archive_hierarchy_references_missing" if @missing.positive?
        return "archive_hierarchy_not_decoded" if @hierarchy_count.zero?
        "graph_limit_reached" if @omitted.positive?
      end

      def connection(id, klass, raw, attributes, index)
        prefix = klass.start_with?("UI") ? "UI" : "NS"
        control = klass.include?("ControlConnector")
        source = @archive.uid(raw[control ? "destination" : "source"]) || @archive.uid(raw[prefix + "Source"])
        return false unless source && @nodes.key?(object_id_for(source))
        target = @archive.uid(raw[control ? "source" : "destination"]) || @archive.uid(raw[prefix + "Destination"])
        target = nil unless target && @archive.objects[target].is_a?(Hash) && @archive.objects[target].key?("$class")
        label = first(*attributes.values_at("label", prefix + "Label", "selector", "identifier", "action"))
        ref, from, to = "archive:#{id}", object_id_for(source), target && object_id_for(target)
        case klass
        when /Outlet/i
          outlet = key("outlet", ref)
          node(outlet, "outlet", label || ref, attributes, "outlet #{ref}")
          edge(key("outlet-edge", ref, "source"), from, outlet, "contains", "outlet source #{source}")
          edge(key("outlet-edge", ref, "destination"), outlet, to, "outlet_to", "outlet #{label || ref}")
        when /Action|EventConnection|ControlConnector/i
          action = key("action", ref)
          fields = { "selector" => label, "destination_id" => target&.to_s }.merge(attributes)
          node(action, "action", label || "unlabeled action", fields, "action #{ref}")
          edge(key("action-edge", ref, "source"), from, action, "target_action", "action source #{source}")
          if label
            selector = key("selector", target&.to_s, label)
            node(selector, "objc_selector", label, { "destination_id" => target&.to_s }, "selector #{label}")
            edge(key("action-edge", ref, "selector"), action, selector, "target_action", "selector #{label}")
          end
          edge(key("action-edge", ref, "destination"), action, to, "target_action", "action destination #{target || 'missing'}")
        when /Segue/i
          edge(key("segue", index), from, to, "segue_to", "segue #{label || ref}")
        else return false
        end
        true
      end

      def key(kind, *parts)
        "#{@prefix}#{kind}:#{JSON.generate(parts)}"
      end

      def object_id_for(id)
        key("object", id.to_s)
      end

      def first(*values)
        values.find { |v| v.is_a?(String) && !v.empty? }
      end

      def evidence(description)
        [{ "kind" => "interface_builder_resource", "description" => description,
           "location" => { "address" => nil, "file_offset" => nil }, "artifact_path" => @name, "artifact_sha256" => @archive.sha }]
      end

      def node(id, kind, name, attributes, description)
        return true if @nodes.key?(id)
        if @nodes.size >= @max_objects
          @omitted += 1
          return false
        end
        entry = { "id" => id, "kind" => kind, "name" => name, "location" => nil,
          "attributes" => attributes, "evidence" => evidence(description) }
        admit(JSON.generate(entry).bytesize)
        @nodes[id] = entry
      end

      def edge(id, from, to, relation, description)
        return unless @nodes.key?(from)
        resolved = @nodes.key?(to)
        edge = { "id" => id, "from" => from, "to" => resolved ? to : nil, "relation" => relation,
          "resolution" => resolved ? "observed" : "unresolved", "evidence" => evidence(description), "limitations" => [] }
        edge["reason"] = to ? "endpoint_omitted_by_object_limit" : "destination_object_missing_or_external" unless resolved
        admit(JSON.generate(edge).bytesize)
        @edges << edge
      end
    end
  end
end
