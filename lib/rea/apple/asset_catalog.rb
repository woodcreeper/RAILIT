require "tmpdir"

module Rea
  module Apple
    class AssetCatalog
      TOOL = "/usr/bin/assetutil"
      RESOURCE_FIELDS = %w[image imageName image_name resourceName resource_name assetName asset_name
                           UIImageName NSImageName NSResourceName UIResourceName].freeze
      COMPLETE = { "status" => "complete", "reason" => nil }.freeze

      def initialize(bundle, args)
        @bundle = bundle
        @offset = Apple.limit(args, "offset", 0, 2**53 - 1, 0)
        @limit = Apple.limit(args, "limit", 1_000, 10_000)
        producer = args.fetch("producer_limits", {})
        raise Error, "Expected producer limits." unless producer.is_a?(Hash) && (producer.keys - ["output_bytes"]).empty?
        @remaining = Apple.limit(producer, "output_bytes", 64 << 20, 128 << 20)
        @catalogs, @records, @total = [], [], 0
      end

      def read
        files = @bundle.files.select { |name| File.basename(name).casecmp?("Assets.car") }
        raise Error, "Too many compiled catalogs." if files.size > 64
        graph = InterfaceBuilder.new(@bundle, {}).read.fetch("graph")
        refs = resource_keys(graph)
        @matches = refs.to_h { |entry| [entry["key"], []] }
        files.each { |path| read_catalog(path) }
        next_offset = @offset + @records.size
        catalog = if @bundle.links.positive?
          { "status" => "unknown", "reason" => "source_names_or_symlink_targets_unexamined" }
        else COMPLETE
        end
        keys = if graph["coverage"].any? { |facet| facet["status"] == "partial" }
          { "status" => "partial", "reason" => "interface_builder_coverage_incomplete" }
        else COMPLETE
        end
        limitations = [
          "Rendition metadata is reported as emitted by the installed assetutil version; private fields and platform-specific interpretations are not normalized.",
          "Asset catalog inspection does not decode or extract rendition image bytes."
        ]
        limitations << "No compiled Assets.car catalog was found among the app bundle's regular files (symlinks are not followed); any resource keys are reported as unmatched." if files.empty?
        limitations << "Exact resource-key joins use only recognized image or asset key fields on decoded Interface Builder resource objects; other archive resource references are not inferred."
        { "catalogs" => @catalogs, "inventory_coverage" => { "scope" => "container-entries", "status" => "complete" },
          "catalog_coverage" => catalog, "resource_key_coverage" => keys, "total_records" => @total,
          "offset" => @offset, "limit" => @limit, "next_offset" => next_offset < @total ? next_offset : nil,
          "truncated" => @records.size != @total, "records" => @records,
          "resource_key_matches" => matches(refs), "limitations" => limitations }
      end

      private

      def read_catalog(path)
        bytes = Rea.read(@bundle.file(path), limit: 128 << 20)
        digest = Digest::SHA256.hexdigest(bytes)
        metadata = run_assetutil(bytes)
        unless metadata.is_a?(Array) && metadata.all?(Hash)
          raise Error, "Expected assetutil metadata rows."
        end
        @catalogs << { "path" => path, "sha256" => digest, "record_count" => metadata.size }
        metadata.each_with_index do |row, index|
          name = row["Name"].is_a?(String) ? row["Name"] : nil
          rendition = row["RenditionName"].is_a?(String) ? row["RenditionName"] : nil
          identity = { "catalog_path" => path, "catalog_sha256" => digest, "rendition_name" => rendition }
          @matches[name]&.push(identity.merge("record_index" => index))
          if @total >= @offset && @records.size < @limit
            @records << identity.merge("index" => index, "kind" => name || rendition ? "rendition" : "catalog",
              "asset_name" => name, "metadata" => row)
          end
          @total += 1
        end
      end

      def resource_keys(graph)
        graph["nodes"].flat_map do |node|
          next [] unless node["kind"] == "resource"
          source = node.fetch("evidence").first
          node["attributes"].filter_map do |field, key|
            next unless RESOURCE_FIELDS.include?(field) && key.is_a?(String) && !key.empty?
            { "source_node_id" => node["id"], "source_path" => source["artifact_path"],
              "source_archive_sha256" => source["artifact_sha256"], "field" => field, "key" => key }
          end
        end
      end

      def matches(references)
        count = 0
        references.map do |ref|
          rows = @matches.fetch(ref["key"])
          count += rows.size
          raise Error, "Too many asset key matches." if count > 100_000
          status = rows.empty? ? "unmatched" : rows.one? ? "matched" : "ambiguous"
          ref.merge("status" => status, "renditions" => rows)
        end
      end

      # The platform reader sees only our read-only snapshot. Its argv never
      # contains names or flags supplied by a caller or an archived document.
      def run_assetutil(bytes)
        raise Error, "Compiled Assets.car inspection requires macOS assetutil." unless File.executable?(TOOL)
        raise Error, "Asset output allowance exhausted." unless @remaining.positive?
        Dir.mktmpdir("railit-assets-") do |dir|
          input = File.join(dir, "Assets.car")
          output = File.join(dir, "metadata.json")
          File.open(input, "wb", 0o400) { |file| file.write(bytes) }
          pid = Process.spawn({ "HOME" => dir, "TMPDIR" => dir }, TOOL, "--info", input,
            unsetenv_others: true, chdir: dir, in: File::NULL, out: output, err: File::NULL, rlimit_fsize: @remaining)
          deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + 60
          begin
            until (done = Process.waitpid2(pid, Process::WNOHANG))
              raise Error, "assetutil timed out." if Process.clock_gettime(Process::CLOCK_MONOTONIC) >= deadline
              sleep 0.02
            end
          ensure
            unless done
              Process.kill("KILL", pid)
              Process.wait(pid)
            end
          end
          raise Error, "assetutil failed or exceeded its output budget." unless done.last.success?
          data = Rea.read(output, limit: @remaining)
          @remaining -= data.bytesize
          Rea.json(data)
        end
      end
    end
  end
end
