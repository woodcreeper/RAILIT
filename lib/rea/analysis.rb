module Rea
  class Analysis
    def initialize
      @inventory = Inventory.new
      @javascript = Javascript.new
      @headers = []
    end

    def call(path, operation: "analyze", display_path: nil, **options)
      absolute = Rea.path(path)
      name = display_path || absolute
      @inventory_only = operation == "inventory_artifact"
      raise Error, "Choose the target itself, not a symbolic link." if File.symlink?(absolute)
      if File.directory?(absolute)
        raise Error, "Expected a file." if display_path
        archive.directory(absolute)
        format = "directory"
        sha = @inventory.tree_digest
        @inventory.add(".", nil, format, File.executable?(absolute), sha: sha, size: File.size(absolute))
      else
        data = Rea.read(absolute, limit: 128 << 20)
        sha = Digest::SHA256.hexdigest(data)
        format, architecture = visit(".", data, File.executable?(absolute), name, sha)
        case format
        when "zip" then archive.zip(data)
        when "asar" then archive.asar(data)
        when "tar" then archive.tar(data)
        end
      end
      subject = Evidence.subject(name, sha, format, architecture)
      if operation == "inspect_sqlite_database" || (operation == "analyze" && format == "sqlite")
        raise Error, "Expected SQLite." unless format == "sqlite"
        result = Database.inspect_bytes(data, **options)
        return Evidence.create(subject, "inspect_sqlite_database", result, parameters: options.transform_keys(&:to_s), confidence: "observed")
      end
      inventory = @inventory.evidence(subject)
      return inventory if operation == "inventory_artifact"
      js = @javascript.result
      operation = js["modules"].any? || format == "asar" || format == "directory" ? "analyze_javascript_application" : "inspect_artifact" if operation == "analyze"
      result = {
        "substeps" => [{ "operation" => "inventory_artifact", "status" => "completed",
                         "evidence_id" => inventory["evidence_id"], "evidence" => inventory }],
        "headers" => @headers
      }.merge(js)
      if data && !Inventory::CONTAINERS.include?(format)
        result["entropy"] = Entropy.new.scan(StringIO.new(data), name, 4096, 0, nil)
      end
      limitations = @javascript.limitations
      limitations << "Static syntax only. Computed imports, aliases and runtime behavior may be missing." if js["modules"].any?
      limitations << "Only native headers were read." if @headers.any?
      limitations << "Archive members are inspected one level deep." if %w[zip tar asar].include?(format)
      Evidence.create(subject, operation, result, limitations: limitations, links: [inventory["evidence_id"]])
    end

    private

    def archive
      Archive.new { |name, data, mode| visit(name, data, mode, name) }
    end

    def visit(path, bytes, executable, name, sha = nil)
      header = Native.header(bytes) if bytes
      format = header ? header["format"] : detect(name, bytes)
      architecture = header&.fetch("architecture", nil)
      @headers << header.merge("path" => path) if header
      @inventory.add(path, bytes, format, executable, sha: sha, architecture: architecture)
      if bytes && !@inventory_only && !header && !Inventory::CONTAINERS.include?(format)
        @javascript.visit(path == "." ? File.basename(name) : path, bytes)
      end
      [format, architecture]
    end

    def detect(name, data)
      return "directory" unless data
      return "sqlite" if data.start_with?("SQLite format 3\0")
      return "zip" if data.start_with?("PK\x03\x04", "PK\x05\x06")
      return "tar" if data.byteslice(257, 5) == "ustar"
      return "asar" if name.downcase.end_with?(".asar") || (data.start_with?("\x04\0\0\0") && data.byteslice(16, 8) == '{"files"')
      return "javascript-bundle" if Javascript::SOURCE.match?(name)
      return "source-map" if name.end_with?(".map")
      return "plist" if data.start_with?("bplist00") || name.end_with?(".plist")
      "file"
    end
  end
end
