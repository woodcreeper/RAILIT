require "securerandom"
require "tmpdir"

module Rea
  class Extraction
    def self.call(path, settings: nil, output_root: nil, occurrence_ids: nil, integrity_policy: nil, expected_sha256: nil)
      raise Error, "Only verified extraction is supported." unless integrity_policy.nil? || integrity_policy == "fail"
      output_root = File.join(Dir.tmpdir, "rea-extracted-#{SecureRandom.uuid}") if output_root.nil?
      new(path, output_root, settings).extract(occurrence_ids, integrity_policy, expected_sha256)
    rescue SystemCallError => e
      raise Error, "Extraction failed. #{e.message}"
    end

    def initialize(path, output, settings = nil)
      @settings = settings
      source = Rea.path(path)
      unless output.is_a?(String) && output.start_with?("/") && !output.include?("\0") && !%w[. ..].include?(File.basename(output))
        raise Error, "Use an absolute output_root with an existing parent."
      end
      parent = File.realpath(File.dirname(output))
      @root = File.join(parent, File.basename(output))
      raise Error, "Output root already exists." if File.exist?(@root) || File.symlink?(@root)
      if File.directory?(source)
        origin = File.realpath(source)
        if parent == origin || parent.start_with?(File.join(origin, ""))
          raise Error, "Choose an output directory outside the input tree."
        end
      end
      @source = path
      @output = output
      @created = {}
    end

    def extract(ids, policy, expected_sha256)
      bytes = {}
      analysis = Analysis.new(settings: @settings) { |name, data| bytes[name] = data }
      record = analysis.call(@source, operation: "inventory_artifact", expected_sha256: expected_sha256)
      inventory = record.fetch("normalized_result")
      unless inventory.dig("coverage", "scope") == "container-entries"
        raise Error, "Choose a directory, ZIP, TAR or packed ASAR."
      end
      entries = select_entries(inventory["occurrences"], ids)
      nodes = inventory["nodes"].to_h { |n| [n["artifact_id"], n] }
      mkdir(@root)
      files = entries.map do |entry|
        name = entry.fetch("logical_path")
        node = nodes.fetch(entry["artifact_id"])
        write_file(name, bytes.fetch(name), node)
      end
      result = report(inventory, entries, files, ids)
      parameters = { "output_root" => @output, "occurrence_ids" => ids, "integrity_policy" => policy }.compact
      parameters["input_path"] = @source unless expected_sha256
      evidence = Evidence.create(record["subject"], "extract_artifact", result, provider: Inventory::PROVIDER,
        parameters: parameters, confidence: "observed", limitations: result["limitations"])
      evidence["caller_input_path"] = @source unless expected_sha256
      evidence
    ensure
      rollback unless evidence
    end

    private

    def select_entries(rows, ids)
      files = rows.select { |row| row["entry_kind"] == "file" && row["logical_path"] != "." }
      return files if ids.nil?
      unless ids.is_a?(Array) && ids.any? && ids.uniq.size == ids.size
        raise Error, "Supply a nonempty list of distinct occurrence IDs."
      end
      wanted = ids.to_h { |id| [id, true] }
      files.select! { |file| wanted.delete(file["occurrence_id"]) }
      raise Error, "Choose regular files from the current inventory." if wanted.any?
      files
    end

    def mkdir(path)
      Dir.mkdir(path, 0o700)
      @created[path] = File.lstat(path)
    end

    def write_file(name, data, node)
      parts = name.split("/")
      filename = parts.pop
      path = @root
      parts.each do |part|
        path = File.join(path, part)
        mkdir(path) unless @created.key?(path)
      end
      file = File.join(path, filename)
      File.open(file, File::WRONLY | File::CREAT | File::EXCL | File::NOFOLLOW, 0o600) do |io|
        @created[file] = io.stat
        io.binmode.write(data)
      end
      unless File.size(file) == node["size"] && Digest::SHA256.file(file).hexdigest == node["sha256"]
        raise Error, "Written file does not match the inventory."
      end
      node.slice("artifact_id", "sha256").merge("relative_path" => name, "bytes_written" => node["size"], "created" => true)
    end

    def rollback
      residual = []
      @created.to_a.reverse_each do |path, original|
        current = File.lstat(path)
        if current.dev == original.dev && current.ino == original.ino
          original.directory? ? Dir.rmdir(path) : File.unlink(path)
        else
          residual << path
        end
      rescue Errno::ENOENT
        next
      rescue SystemCallError
        residual << path
      end
      raise Error, "Extraction cleanup incomplete for #{residual.join(", ")}." if residual.any?
    end

    def report(inventory, entries, files, ids)
      manifest = {
        "source_manifest_id" => inventory.dig("manifest", "manifest_id"),
        "selected_occurrence_ids" => entries.map { |e| e["occurrence_id"] }.sort,
        "files_sha256" => Evidence.digest(files), "output_root_alias" => "$OUTPUT_ROOT"
      }
      manifest["extraction_id"] = "aex_#{Evidence.digest(manifest)}"
      limits = inventory["limitations"].dup
      limited = 0
      entries.each_with_index do |entry, index|
        next if entry["limitations"].empty?
        files[index]["limitations"] = entry["limitations"]
        limited += 1
      end
      limits << "#{limited} extracted file(s) carry their inventory occurrence's limitations in artifacts[].limitations." if limited.positive?
      scope = if ids
        "Only caller-selected regular occurrences exposed by the active artifact reader were materialized; unselected entries and nested archive members were not extracted. Inventory integrity checks still cover the full input."
      else
        "All regular files exposed by the active artifact reader were materialized."
      end
      inventory.slice("manifest", "coverage", "provenance", "integrity_contradictions").merge(
        "extraction_manifest" => manifest, "output_root" => @root, "artifacts" => files, "containment_verified" => true,
        "cleanup" => { "attempted" => false, "verified" => true, "residual_paths" => [] },
        "limitations" => limits + [scope, "Publication verifies the selected inventoried regular files; it does not establish complete content decoding."])
    end
  end
end
