module Rea
  module Packages
    class Oci < Reader
      NAME = "REA OCI image layout reader"
      LIMITATIONS = [
        "This workflow reads an OCI image-layout directory without decompressing layers, executing the image, or contacting a registry. Tar image layouts are not inspected.",
        "Layer contents are not listed; decompression is a follow-up."
      ].freeze
      INDEX = %w[application/vnd.oci.image.index.v1+json application/vnd.docker.distribution.manifest.list.v2+json].freeze
      MANIFEST = %w[application/vnd.oci.image.manifest.v1+json application/vnd.docker.distribution.manifest.v2+json].freeze
      CONFIG = %w[application/vnd.oci.image.config.v1+json application/vnd.docker.container.image.v1+json].freeze
      PARTIAL = %w[missing_blob symlink_blob unsupported_digest_algorithm nested_index_depth_exceeded blob_oversize malformed_blob_json].freeze
      SHA = /\A(?:sha256:[a-fA-F0-9]{64}|sha512:[a-fA-F0-9]{128})\z/
      DIGEST = /\A[a-z0-9]+(?:[+._-][a-z0-9]+)*:[a-zA-Z0-9=_-]+\z/

      def call
        @max_json = limit("max_json_bytes", 1 << 20, 16 << 20, 16)
        @max_blob = limit("max_blob_bytes", 64 << 20, 512 << 20, 16)
        @max_entries = limit("max_entries", 4096, 65_536)
        @max_depth = limit("max_index_depth", 4, 8)
        @config_bytes = limit("max_config_bytes", 64 << 20, 512 << 20, 16)
        @descriptor_bytes = limit("max_descriptor_bytes", 64 << 20, 512 << 20, 16)
        @descriptors = limit("max_descriptors", 65_536, 1 << 20)
        @include_env = @args.fetch("include_env_values", true)
        raise Error, "Invalid include_env_values." unless [true, false].include?(@include_env)
        @limitations << "Config Env values are omitted (null) because include_env_values was set to false." unless @include_env
        @json_bytes = 0
        @entries, @seen, @references, @configs = {}, {}, {}, {}
        @images, @indexes, @findings = [], [], []
        scan
        layout, layout_hash = document("oci-layout")
        version = text(layout["imageLayoutVersion"])
        raise Error, "Missing OCI layout version." unless version
        root, index_hash = document("index.json")
        type = text(root["mediaType"]) || text(root["media_type"]) || INDEX.first
        @queue = [["sha256:#{index_hash}", type, 0, root]]
        @queue.each { |digest, media, depth, doc| index(digest, media, depth, doc || blob_json(digest)) }
        snapshot = { "oci_layout_digest" => layout_hash, "index_digest" => index_hash, "layout_version" => version }
        artifact = snapshot.merge("path" => @path, "format" => "directory", "snapshot_sha256" => Evidence.digest(snapshot))
        records = blobs
        partial = @truncated || @findings.any? { |finding| PARTIAL.include?(finding["kind"]) }
        result = { "artifact" => artifact, "indexes" => @indexes, "images" => @images, "blobs" => records,
          "findings" => @findings, "limitations" => @limitations, "coverage" => { "status" => partial ? "partial" : "complete",
            "entries_examined" => @entries.size, "blobs_hashed" => records.count { |row| row["hashed"] }, "json_bytes_read" => @json_bytes } }
        unknown = { "identity" => { "kind" => "unknown", "reason" => "not-observed" }, "name" => nil, "local_path" => nil }
        evidence(unknown, result, authority: "analyst-inference")
      end

      private

      def text(value) = value.is_a?(String) ? clean(value) : nil
      def object(value) = value.is_a?(Hash) ? value : {}
      def array(value) = value.is_a?(Array) ? value : []
      def pairs(value) = object(value).filter_map { |key, v| { "name" => key, "value" => v } if v.is_a?(String) }

      def finding(kind, message, digest, path = nil)
        @findings << { "kind" => kind, "message" => message, "digest" => digest, "path" => path }
      end

      # Only the scanned tree supplies paths. Never follow a descriptor URL or a symbolic link.
      def scan
        raise Error, "Choose a local OCI image-layout directory." unless File.lstat(@path).directory?
        todo = [""]
        until todo.empty?
          prefix = todo.pop
          Dir.each_child(File.join(@path, prefix)) do |name|
            raise Error, "Exceeded max_entries." if @entries.size >= @max_entries
            raise Error, "Invalid OCI file name." unless name.valid_encoding?
            relative = prefix + name
            stat = File.lstat(File.join(@path, relative))
            @entries[relative] = stat
            todo << relative + "/" if stat.directory? && (relative == "blobs" || relative.start_with?("blobs/"))
          end
        end
      end

      def local_file(relative)
        path = File.join(@path, relative)
        raise Error, "OCI entry changed or is linked." unless @entries.fetch(relative).file? && File.realpath(path) == File.join(File.realpath(@path), relative)
        File.open(path, File::RDONLY | File::NOFOLLOW | File::NONBLOCK) do |io|
          previous, current = @entries[relative], io.stat
          raise Error, "OCI entry changed." unless current.file? && current.ino == previous.ino && current.dev == previous.dev && current.size == previous.size
          yield io.binmode
        end
      end

      def document(path)
        raise Error, "Missing OCI #{path}." unless @entries[path]&.file?
        raise Error, "Exceeded max_json_bytes." if @entries[path].size > @max_json
        raw = local_file(path) { |io| io.read(@max_json + 1) || "".b }
        raise Error, "OCI file changed." unless raw.bytesize == @entries[path].size
        @json_bytes += raw.bytesize
        doc = Rea.json(raw)
        raise Error, "Expected an OCI JSON object." unless doc.is_a?(Hash)
        [doc, Digest::SHA256.hexdigest(raw)]
      end

      def blob_path(digest)
        return unless DIGEST.match?(digest)
        digest = digest.downcase if SHA.match?(digest)
        "blobs/#{digest.tr(":", "/")}"
      end

      def blob_json(digest)
        path = blob_path(digest)
        return unless path && @entries[path]&.file?
        document(path).first
      rescue Error => e
        raise unless ["Invalid JSON document.", "Expected an OCI JSON object."].include?(e.message)
        @truncated = true
        finding("malformed_blob_json", "Blob #{digest} is not a JSON object.", digest, path)
        nil
      end

      def descriptor(item, index: false)
        @descriptors -= 1
        raise Error, "Exceeded max_descriptors." if @descriptors.negative?
        item = object(item)
        type = text(item["mediaType"]) || text(item["media_type"])
        digest = text(item["digest"])
        raise Error, "Invalid OCI descriptor." unless type && digest
        size = item["size"]
        size = nil unless size.is_a?(Integer) && size.between?(0, (1 << 53) - 1)
        @descriptor_bytes -= type.bytesize + digest.bytesize
        row = { "media_type" => type, "digest" => digest, "size" => size }
        if index
          if (raw = item["platform"]).is_a?(Hash)
            platform = %w[os architecture variant].to_h { |key| [key, text(raw[key])] }.merge("os_version" => text(raw["os.version"]))
            @descriptor_bytes -= platform.values.compact.sum(&:bytesize)
          end
          annotations = pairs(item["annotations"])
          @descriptor_bytes -= JSON.generate(annotations).bytesize - 2
          row.merge!("platform" => platform, "annotations" => annotations)
        end
        raise Error, "Exceeded max_descriptor_bytes." if @descriptor_bytes.negative?
        @references[digest] ||= row
        row
      end

      def index(digest, type, depth, doc)
        return unless doc
        raise Error, "Missing OCI index manifests." unless doc["manifests"].is_a?(Array)
        rows = doc["manifests"].map { |item| descriptor(item, index: true) }
        @indexes << { "digest" => digest, "media_type" => type, "schema_version" => doc["schemaVersion"], "depth" => depth, "entries" => rows }
        rows.each do |row|
          id, media = row.values_at("digest", "media_type")
          next if @seen[id]
          @seen[id] = true
          if INDEX.include?(media)
            if depth >= @max_depth
              @truncated = true
              finding("nested_index_depth_exceeded", "Nested index #{id} exceeds max_index_depth #{@max_depth}.", id)
            else
              @queue << [id, media, depth + 1, nil]
            end
          elsif MANIFEST.include?(media)
            image(id, media, blob_json(id))
          else
            @truncated = true
            finding("unknown_media_type", "Descriptor media type #{JSON.generate(media)} is unknown.", id)
          end
        end
      end

      def image(digest, type, doc)
        return unless doc
        raise Error, "Invalid OCI manifest layers." unless doc["layers"].is_a?(Array)
        layers = doc["layers"].map do |value|
          layer = descriptor(value)
          layer.merge("present" => !!@entries[blob_path(layer["digest"])]&.file?)
        end
        config = descriptor(doc["config"])
        id = config["digest"]
        @configs[id] ||= configuration(CONFIG.include?(config["media_type"]) ? blob_json(id) : nil)
        facts = @configs[id]
        @config_bytes -= JSON.generate(facts).bytesize
        raise Error, "Exceeded max_config_bytes." if @config_bytes.negative?
        @images << facts.merge("digest" => digest, "media_type" => type, "config_digest" => id, "layers" => layers)
      end

      def configuration(doc)
        doc = object(doc)
        runtime = object(doc["config"])
        facts = %w[architecture os variant created author].to_h { |k| [k, text(doc[k])] }
        %w[User Env Entrypoint Cmd WorkingDir ExposedPorts Volumes Labels StopSignal].each do |key|
          value = runtime[key] || runtime[key.sub(/\A./, &:downcase)]
          name = key.gsub(/([a-z])([A-Z])/, '\1_\2').downcase
          facts[name] = case key
          when "Env"
            array(value).grep(String).filter_map do |entry|
              k, sep, v = entry.partition("=")
              { "name" => k, "value" => @include_env && !sep.empty? ? v : nil } unless k.empty?
            end
          when "Entrypoint", "Cmd" then value if value.is_a?(Array) && value.all?(String)
          when "ExposedPorts", "Volumes" then object(value).keys.reject(&:empty?)
          when "Labels" then pairs(value)
          else text(value)
          end
        end
        facts["rootfs_diff_ids"] = array(object(doc["rootfs"])["diff_ids"]).grep(String)
        facts["history"] = array(doc["history"]).grep(Hash).map do |entry|
          empty = entry.fetch("empty_layer", entry["emptyLayer"])
          { "created" => text(entry["created"]), "created_by" => entry["created_by"] || entry["createdBy"],
            "empty_layer" => [true, false].include?(empty) ? empty : nil, "comment" => entry["comment"] }
        end
        facts
      end

      def blobs
        referenced = {}
        records = @references.map do |digest, row|
          path = blob_path(digest)
          referenced[path] = true
          blob(digest, path, row)
        end
        if @truncated
          @limitations << "The reference graph was not fully examined, so blobs it did not reach are listed with an unknown referenced status instead of being reported as unreferenced."
        end
        @entries.each do |path, stat|
          next if stat.directory? || referenced[path] || !path.match?(%r{\Ablobs/[^/]+/[^/]+\z})
          digest = path.delete_prefix("blobs/").tr("/", ":")
          finding("unreferenced_blob", "Blob #{path} is not referenced by the index, manifests, or configs.", digest, path) unless @truncated
          records << blob(digest, path, nil)
        end
        records
      end

      def blob(digest, path, descriptor)
        file = @entries[path]
        kind = !file ? "missing" : file.file? ? "file" : file.symlink? ? "symlink" : "other"
        size = descriptor ? descriptor["size"] : file.size
        row = { "digest" => digest, "path" => path || digest, "media_type" => descriptor&.[]("media_type"),
          "declared_size" => size, "observed_size" => file&.file? ? file.size : nil, "present" => kind == "file",
          "hashed" => false, "sha256" => nil, "sha512" => nil, "referenced" => descriptor ? true : @truncated ? nil : false, "kind" => kind }
        return row unless descriptor
        if !SHA.match?(digest)
          finding("unsupported_digest_algorithm", "Digest #{digest} uses an unsupported algorithm.", digest)
        elsif !file
          finding("missing_blob", "Referenced blob #{digest} is missing.", digest, path)
        elsif kind == "symlink"
          finding("symlink_blob", "Blob #{digest} is a symlink and was not followed.", digest, path)
        elsif !file.file?
          finding("missing_blob", "Referenced blob #{digest} is not a regular file.", digest, path)
        else
          if size && size != file.size
            finding("size_mismatch", "Blob #{digest} declared size #{size} disagrees with file size #{file.size}.", digest, path)
          end
          if file.size > @max_blob
            finding("blob_oversize", "Blob #{digest} exceeds the #{@max_blob}-byte hash budget.", digest, path)
          else
            verify_blob(row, path, file.size)
          end
        end
        row
      end

      def verify_blob(row, path, size)
        digest, declared = row.values_at("digest", "declared_size")
        algorithm, expected = digest.split(":", 2)
        sha256 = Digest::SHA256.new
        sha512 = Digest::SHA512.new if algorithm == "sha512"
        local_file(path) do |io|
          bytes = 0
          while (chunk = io.read(64 << 10))
            bytes += chunk.bytesize
            raise Error, "OCI blob changed." if bytes > size
            sha256 << chunk
            sha512 << chunk if sha512
          end
          raise Error, "OCI blob changed." unless bytes == size
        end
        row.merge!("hashed" => true, "sha256" => sha256.hexdigest, "sha512" => sha512&.hexdigest)
        if expected.downcase != row[algorithm]
          finding("digest_mismatch", "Blob #{digest} content does not match its digest.", digest, path)
        end
        if declared && declared != size
          finding("size_mismatch", "Blob #{digest} hashed #{size} bytes; descriptor size is #{declared}.", digest, path)
        end
      end
    end
  end
end
