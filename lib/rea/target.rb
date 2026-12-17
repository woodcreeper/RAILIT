require "securerandom"
require "tempfile"
require "time"

module Rea
  class Target
    PATH = { type: "string", minLength: 1, description: "Absolute local path" }.freeze
    TOOLS = {
      "reset_investigation" => ["Discard evidence and questions while retaining the active target. An optional checkpoint is written first.",
        { save_path: PATH, overwrite: { type: "boolean", enum: [false] } }, []],
      "open_binary" => ["Bind a local file or directory by SHA-256 for read-only artifact inspection. No code is run.",
        { path: PATH, provider_id: { type: "string", enum: ["auto", Inventory::PROVIDER["id"]] } }, %w[path]],
      "binary_session" => ["Report the active target, retained evidence counts and available static tools.",
        { detail: { type: "string", enum: %w[summary complete] }, refresh_candidates: { type: "boolean" } }, []],
      "close_binary" => ["Release the open target and keep the investigation's evidence and unknowns.", {}, []],
      "export_evidence_bundle" => ["Publish retained evidence and unknown history as canonical JSON at a new path.",
        { path: PATH, overwrite: { type: "boolean", enum: [false] } }, %w[path]]
    }.freeze

    attr_reader :resources

    def initialize(absolute: true, settings: nil)
      @settings = settings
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

    def navigation
      @navigation ||= Navigation.new(self, @settings)
    end

    def open_resources(path)
      reply = Apple.call("open_bundle_resources", { "path" => path })
      @navigation = nil
      @resources = reply.fetch("result")
      @active = nil
      reply
    end

    def apple_input(args)
      if resources
        args["archive"] = args.delete("path") if args.key?("path")
        args["resource_root"] = resources
        args["path"] = resources.fetch("canonical_path")
      elsif args.key?("path") && (!@active || args["path"].to_s.start_with?("/"))
        local(args["path"])
      else
        args["archive"] = args.delete("path") if args.key?("path")
        args["path"] = path
        args["expected_sha256"] = sha256
      end
    end

    def call(name, args, records, unknowns)
      result = case name
      when "open_binary"
        unless TOOLS[name][1][:provider_id][:enum].include?(args.fetch("provider_id", "auto"))
          raise Error, "Only local artifact inspection is available."
        end
        @active = identify(local(args["path"]))
        @resources = @navigation = nil
        @active
      when "binary_session"
        status(args, records.values, unknowns)
      when "close_binary"
        @navigation = @resources = @active = nil
      when "reset_investigation"
        raise Error, "Choose a new checkpoint path." unless args.fetch("overwrite", false) == false
        summary = { "cleared_evidence_records" => records.size, "cleared_unknown_revisions" => unknowns.size,
          "cleared_unknown_heads" => unknowns.map { |row| row["unknown_id"] }.uniq.size, "retained_target" => !!(@active || resources) }
        if args.key?("save_path")
          summary["saved_bundle"] = Target.export(local(args["save_path"]), records.values, unknowns)
        end
        records.clear
        unknowns.clear
        summary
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
        inventory = Analysis.new(settings: @settings).call(path, operation: "inventory_artifact")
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
      if resources
        result.merge!("open" => true, "resource_root" => resources, "session_kind" => "bundle_resources",
          "analysis_provider_candidates_observed" => "not_applicable")
      end
      result
    end

    def availability(detail)
      names = Session::TOOLS.keys.sort
      groups = names.group_by do |name|
        effects = case name
        when "export_evidence_bundle" then %w[writesFilesystem]
        when "extract_artifact", "export_web_scripts", "reset_investigation" then %w[mutatesSession writesFilesystem]
        when "binary_session", "get_evidence_bundle", "inspect_evidence_bundle", "capabilities", "compare_bundles",
             "list_unknowns", "verify_unknown_resolution", "inspect_analysis_settings", *Guidance::NAMES, *Reconstruction::NAMES then []
        else %w[mutatesSession]
        end
        [requirement(name), detail == "complete" ? effects : []]
      end
      groups.map do |(requirement, effects), tools|
        group = { "names" => tools, "available" => !requirement,
          "reason" => requirement ? "prerequisite_missing" : "available", "remediation" => requirement }
        group["effects"] = effects if detail == "complete"
        group
      end
    end

    def requirement(name)
      bound = Darwin::NAMES.include?(name) && !Session::TOOLS.fetch(name)[1].key?(:path)
      if (bound || Navigation::NAMES.include?(name)) && (!@active || @active["kind"] == "directory")
        return "Open a local file with open_binary."
      end
      if bound && name != "demangle_swift" && !@active["format"].start_with?("mach-o")
        return "Select a Mach-O file with open_binary."
      end
      if %w[decode_interface_builder inspect_asset_catalog].include?(name) && !resources && @active&.fetch("kind") != "directory"
        return "Select an app bundle with open_bundle_resources."
      end
      tool = { "inspect_signature" => "codesign", "demangle_swift" => "swift-demangle" }[name]
      return "Install #{tool} on macOS." if tool && Darwin::Reader::TOOLS.fetch(tool).none? { |p| File.executable?(p) }
      return "Requires macOS assetutil." if name == "inspect_asset_catalog" && !File.executable?(Apple::AssetCatalog::TOOL)
      Clients.requirement(name) if Clients::NAMES.include?(name)
    end
  end
end
