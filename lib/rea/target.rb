require "securerandom"
require "tempfile"
require "time"

module Rea
  class Target
    PATH = { type: "string", minLength: 1, description: "Absolute local path" }.freeze
    TOOLS = {
      "open_binary" => ["Bind a local file or directory by SHA-256 for read-only artifact inspection. No code is run.",
        { path: PATH, provider_id: { type: "string", enum: ["auto", Inventory::PROVIDER["id"]] } }, %w[path]],
      "binary_session" => ["Report the active target, retained evidence counts and available static tools.",
        { detail: { type: "string", enum: %w[summary complete] }, refresh_candidates: { type: "boolean" } }, []],
      "close_binary" => ["Release the open target and keep the investigation's evidence and unknowns.", {}, []],
      "export_evidence_bundle" => ["Publish retained evidence and unknown history as canonical JSON at a new path.",
        { path: PATH, overwrite: { type: "boolean", enum: [false] } }, %w[path]]
    }.freeze

    def initialize(absolute: true)
      @absolute = absolute
      @run_id = SecureRandom.uuid
      @started = Time.now.utc.iso8601(3)
    end

    def path
      raise Error, "Call open_binary first or supply an explicit path." unless @active
      @active.fetch("path")
    end

    def sha256
      @active&.fetch("sha256")
    end

    def subject
      Evidence.subject(path, sha256, @active["format"], @active["architecture"]) if @active
    end

    def call(name, args, records, unknowns)
      result = case name
      when "open_binary"
        unless TOOLS[name][1][:provider_id][:enum].include?(args.fetch("provider_id", "auto"))
          raise Error, "Only local artifact inspection is available."
        end
        @active = identify(local(args["path"]))
      when "binary_session"
        status(args, records.values, unknowns)
      when "close_binary"
        @active = nil
      when "export_evidence_bundle"
        raise Error, "Choose a new destination." unless args.fetch("overwrite", false) == false
        Target.export(local(args["path"]), records.values, unknowns)
      end
      { "result" => result }
    rescue SystemCallError => e
      raise Error, e.message
    end

    def self.export(path, records, unknowns)
      bundle = Evidence.bundle(records, unknowns)
      bytes = JSON.generate(bundle, rfc8785: true)
      publish(path, bytes)
      { "path" => path, "bytes" => bytes.bytesize, "records" => bundle["records"].size, "unknowns" => unknowns.size }
    end

    # A same-directory hard link publishes the complete file without a check-then-replace race.
    def self.publish(path, bytes)
      Tempfile.create(".railit-", File.dirname(path), binmode: true) do |file|
        file.write(bytes)
        file.fsync
        file.close
        File.link(file.path, path)
      end
    rescue Errno::EEXIST
      raise Error, "Destination already exists."
    end

    private

    def local(input)
      path = Rea.path(input)
      raise Error, "MCP requires absolute paths." if @absolute && !input.start_with?("/")
      path
    end

    def identify(path)
      raise Error, "Choose the target itself, not a symbolic link." if File.symlink?(path)
      if File.directory?(path)
        inventory = Analysis.new.call(path, operation: "inventory_artifact")
        sha = inventory.dig("subject", "identity", "sha256")
        format = kind = "directory"
      else
        bytes = Rea.read(path, limit: Analysis::MAX_FILE_BYTES)
        sha = Digest::SHA256.hexdigest(bytes)
        header = Native.header(bytes)
        format = header ? header["format"] : Analysis.detect(path, bytes)
        format = "javascript" if format == "javascript-bundle"
        kind = if header then "executable"
        elsif Inventory::CONTAINERS.include?(format) then "archive"
        else "artifact"
        end
      end
      { "path" => path.freeze, "sha256" => sha.freeze, "kind" => kind, "format" => format,
        "architecture" => header&.fetch("architecture", nil) }.freeze
    end

    def status(args, records, unknowns)
      detail = args.fetch("detail", "summary")
      refresh = args.fetch("refresh_candidates", false)
      raise Error, "Choose summary or complete." unless %w[summary complete].include?(detail)
      raise Error, "refresh_candidates must be a boolean." unless [true, false].include?(refresh)
      result = {
        "open" => !!@active, "detail" => detail, "cleanup_pending" => false,
        "investigation" => {
          "evidence_records" => records.size, "unknown_revisions" => unknowns.size,
          "unknown_heads" => unknowns.map { |row| row["unknown_id"] }.uniq.size, "persistence" => "memory",
          "retained_representation_bytes" => records.sum { |row| JSON.generate(row).bytesize } +
            unknowns.sum { |row| JSON.generate(row).bytesize }
        },
        "analysis_provider_binding" => nil, "analysis_provider_candidates" => [],
        "analysis_provider_candidates_observed" => refresh || !@active ? "status_request" : "target_selection",
        "analysis_run" => { "run_id" => @run_id, "process_lineage" => { "status" => "not_observed" } },
        "analysis_activity" => { "status" => "not_observed", "providers" => [] },
        "provider_operation_health" => nil,
        "server_identity" => { "server" => { "name" => "railit", "version" => VERSION, "started_at" => @started } },
        "capabilities" => [{ "provider" => Inventory::PROVIDER,
          "shared_limitations" => ["Static local inspection only. No native analysis engine is started."],
          "groups" => [{ "operations" => %w[inspect_artifact inventory_artifact], "effects" => [], "available" => true },
                       { "operations" => ["extract_artifact"], "effects" => ["may_write_filesystem"], "available" => true }] }],
        "tool_availability" => { "groups" => availability(detail) }
      }
      result["omitted_fields"] = %w[tool_availability.groups.effects] if detail == "summary"
      result.merge!(@active) if @active
      result
    end

    def availability(detail)
      names = Session::TOOLS.keys.sort
      groups = detail == "summary" ? { [] => names } : names.group_by do |name|
        case name
        when "export_evidence_bundle" then %w[writesFilesystem]
        when "extract_artifact" then %w[mutatesSession writesFilesystem]
        when "binary_session", "get_evidence_bundle", "inspect_evidence_bundle", "capabilities", "compare_bundles",
             "list_unknowns", "verify_unknown_resolution" then []
        else %w[mutatesSession]
        end
      end
      groups.map do |effects, tools|
        group = { "names" => tools, "available" => true, "reason" => "available", "remediation" => nil }
        group["effects"] = effects if detail == "complete"
        group
      end
    end
  end
end
