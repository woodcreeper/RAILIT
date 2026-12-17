require_relative "test_helper"
require "rubygems/package"

class PackagesTest < ActiveSupport::TestCase
  setup { @session = Rea::Session.new }

  def report(type, path, **args)
    evidence = @session.call("inspect_#{type}", args.merge(path: path))
    assert_equal evidence, Rea::Evidence.verify!(evidence)
    evidence.fetch("normalized_result")
  end

  test "Cargo inspects just the supplied manifest and retains conditional, inherited and aliased declarations" do
    file = write("Cargo.toml", <<~TOML)
      [package]
      name = "acme"
      edition = "2024"
      version.workspace = true
      [workspace]
      members = ["crates/*"]
      [dependencies]
      my_lib = { package = "lib", path = "../missing", optional = true }
      util = { git = "https://demo:private@example.test/repo", tag = "1.0" }
      [target.'cfg(unix)'.build-dependencies]
      system = { workspace = true }
      [workspace.dependencies]
      system = "1"
      [features]
      cli = ["dep:my_lib"]
    TOML
    result = report("cargo_manifest", file)
    assert_equal "inherited", result.dig("packages", 0, "version")
    assert_equal %w[path git workspace registry], result["dependencies"].pluck("source")
    assert_equal "my_lib", result.dig("dependencies", 0, "alias")
    assert_equal "cfg(unix)", result.dig("dependencies", 2, "target")
    assert_equal ["dep:my_lib"], result.dig("features", 0, "enables")
    assert_equal "https://example.test/repo tag=1.0", result.dig("dependencies", 1, "source_detail")
    refute_includes JSON.generate(result), "private"
    assert_raises(Rea::Error) { report("cargo_manifest", file, max_file_bytes: 5) }
  end

  test "Cargo marks unsupported and malformed declarations as partial" do
    path = write("Cargo.toml", "[workspace]\n[workspace.dependencies]\nbroken = true\n[patch.crates-io]\n")
    result = report("cargo_manifest", path)
    assert_equal "partial", result.dig("source_coverage", "status")
    assert_equal %w[invalid-dependency-declaration unsupported-manifest-form], result["diagnostics"].pluck("code")
    assert_raises(Rea::Error) { report("cargo_manifest", write("Cargo.toml", "[package]\nname = [")) }
  end

  test "Debian archives inventory scripts, control dependencies and digest paths without extracting data" do
    control = tar("control" => "Package: sample\nVersion: 1:2.4-3\nDepends: foo:any (>= 1) | bar [!armel]\n",
      "preinst" => "#!/bin/sh\n# content omitted\n", "md5sums" => "#{"0" * 32}  bin/app\n")
    data = tar("bin/app" => "hello", "etc/conf" => "")
    file = write("sample.deb", ar("debian-binary" => "2.0\n", "control.tar.gz" => Zlib.gzip(control), "data.tar" => data))
    result = report("deb_package", file)
    assert_equal "complete", result.dig("coverage", "status")
    assert_equal "2.4", result.dig("control", "version", "upstream")
    assert_equal "/bin/sh", result.dig("control", "maintainer_scripts", 0, "interpreter")
    refute_includes JSON.generate(result), "content omitted"
    assert_equal %w[foo bar], result.dig("control", "relationships", "depends", 0).pluck("name")
    assert result.dig("control", "relationships", "depends", 0, 1, "arch_restriction", "negated")
    assert_equal 1, result.dig("md5sums_cross_check", "missing_from_md5sums")
    assert_raises(Rea::Error) { report("deb_package", file, max_control_bytes: 80) }
    assert_raises(Rea::Error) { report("deb_package", file, max_data_entries: 1) }
    assert_raises(Rea::Error) { report("deb_package", write("broken.deb", "!<arch>\ninvalid")) }
  end

  test "OCI checks the descriptor graph and digests, masks requested env values, and enforces bounds" do
    layer = blob("layer.v1.tar", "layer bytes")
    config = blob("config.v1+json", { architecture: "arm64", config: { Env: ["BUILD=demo"], Cmd: ["test"] } })
    manifest = blob("manifest.v1+json", { schemaVersion: 2, config: config, layers: [layer] })
    write("oci-layout", JSON.generate(imageLayoutVersion: "1.0.0"))
    write("index.json", JSON.generate(schemaVersion: 2, manifests: [manifest]))
    result = report("oci_image_layout", @dir, include_env_values: false)
    assert_equal "complete", result.dig("coverage", "status")
    assert_equal 3, result.dig("coverage", "blobs_hashed")
    assert_equal "arm64", result.dig("images", 0, "architecture")
    assert_equal [{ "name" => "BUILD", "value" => nil }], result.dig("images", 0, "env")
    assert_raises(Rea::Error) { report("oci_image_layout", @dir, max_descriptors: 2) }
    assert_raises(Rea::Error) { report("oci_image_layout", @dir, max_entries: 1) }
    path = File.join(@dir, "blobs", layer[:digest].tr(":", "/"))
    File.binwrite(path, "altered")
    assert_includes report("oci_image_layout", @dir)["findings"].pluck("kind"), "digest_mismatch"
    File.unlink(path)
    File.symlink(File.join(@dir, "index.json"), path)
    result = report("oci_image_layout", @dir)
    assert_equal "partial", result.dig("coverage", "status")
    assert_includes result["findings"].pluck("kind"), "symlink_blob"
    assert_equal 2, result.dig("coverage", "blobs_hashed")
  end

  test "OpenAPI retains declared and unknown slots with local JSON pointers and redacted remote references" do
    path = write("api.json", JSON.generate(openapi: "3.2.0", info: { title: "Demo", version: "1" },
      paths: { "/a" => { "$ref" => "#/components/pathItems/common" },
        "/b" => { "$ref" => "https://demo:private@example.test/api", get: {} },
        "/c" => { "$ref" => "#/paths/~1c" } },
      components: { pathItems: { common: { query: { operationId: "lookup" }, additionalOperations: { REPORT: {} } } } }))
    result = report("api_contract", path)
    assert_equal %w[QUERY REPORT GET], result["operations"].pluck("method")
    assert_equal "lookup", result.dig("operations", 0, "declared_id")
    assert_equal "unknown", result.dig("operations", 2, "state")
    assert_equal "cyclic-reference", result.dig("path_item_references", 2, "reason")
    assert_equal 2, result.dig("summary", "unresolved_path_items")
    refute_includes JSON.generate(result), "private"
    assert_raises(Rea::Error) { report("api_contract", path, format: "graphql-sdl") }
  end

  test "OpenAPI YAML preserves alias declarations, rejects duplicate keys and bounds expansions" do
    yaml = <<~YAML
      openapi: 3.1.0
      info: { title: Demo, version: "1" }
      paths:
        /a: &a
          get: { operationId: lookup }
        /b: *a
        /c: *a
    YAML
    path = write("api.yaml", yaml)
    result = report("api_contract", path, format: "openapi-yaml")
    assert_equal %w[/a /b /c], result["operations"].pluck("path")
    assert_equal "complete-within-scope", result.dig("source_coverage", "status")
    assert_raises(Rea::Error) { report("api_contract", path, format: "openapi-yaml", max_alias_expansions: 1) }
    assert_raises(Rea::Error) { report("api_contract", write("api.yaml", yaml + "paths: {}\n"), format: "openapi-yaml") }
  end

  test "safetensors hash scope separates declarations from payload and preserves unknown types" do
    header = JSON.generate("__metadata__" => { title: "demo" }, "a/b" => { dtype: "F32", shape: [2], data_offsets: [0, 8] },
      "more" => { dtype: "custom", shape: [3], data_offsets: [8, 11] })
    prefix = [header.bytesize].pack("Q<") + header
    path = write("model.safetensors", prefix + "a" * 11)
    result = report("model_artifact", path)
    assert_equal "5", result.dig("totals", "parameter_count")
    assert_equal "/a~1b", result.dig("tensors", 0, "json_pointer")
    assert_equal "partial", result.dig("coverage", "storage_sizes")
    assert_equal prefix.bytesize, result.dig("artifact", "bytes_read")
    assert_nil result.dig("artifact", "sha256")
    File.binwrite(path, prefix + "b" * 11)
    assert_equal result, report("model_artifact", path)
    full = report("model_artifact", path, hash: "full")
    assert_equal Digest::SHA256.file(path).hexdigest, full.dig("artifact", "sha256")
    assert_equal result.dig("artifact", "header_sha256"), full.dig("artifact", "header_sha256")
    assert_raises(Rea::Error) { report("model_artifact", write("truncated", prefix)) }
    assert_raises(Rea::Error) { report("model_artifact", write("broken", "bad")) }
  end

  test "BEAM reports compact atoms and table offsets within the declared form" do
    body = "BEAM".b
    { "AtU8" => [-2].pack("N") + "@demoPhello", "ExpT" => [1, 2, 1, 5].pack("N*"),
      "Code" => [16, 0, 169, 4, 2, 0].pack("N*"), "LitT" => "opaque" }.each do |name, data|
      body << name << [data.bytesize].pack("N") << data << "\0" * (-data.bytesize % 4)
    end
    path = write("demo.beam", "FOR1" + [body.bytesize].pack("N") + body + "tail")
    result = report("erlang_beam", path)
    assert_equal "demo", result["module"]
    assert_equal "hello", result.dig("exports", 0, "function")
    assert_equal 4, result.dig("code", "instructions", "bytes")
    assert_equal 4, result.dig("coverage", "trailing_bytes")
    assert_equal "partial", result.dig("coverage", "status")
    assert_raises(Rea::Error) { report("erlang_beam", path, max_atoms: 1) }
    assert_raises(Rea::Error) { report("erlang_beam", path, max_chunks: 2) }
    assert_raises(Rea::Error) { report("erlang_beam", write("broken.beam", "FOR1")) }
  end

  test "kernel config distinguishes valid, malformed and truncated IKCFG framing" do
    prefix = "\x7fELF".b.ljust(64, "\0") + "Linux version 6.8.0 (build@host) (gcc) #1 SMP\0IKCFG_ST"
    config = "CONFIG_FIRST=y\nCONFIG_LOCAL=\"ok\"\n# CONFIG_EXTRA is not set\nCONFIG_HZ=100\n"
    path = write("image", prefix + Zlib.gzip(config) + "IKCFG_ED")
    result = report("kernel_build_config", path, name: "CONFIG_EXTRA")
    assert_equal "6.8.0", result.dig("banner", "version")
    assert_equal "not_set", result.dig("config", "entries", 0, "kind")
    assert_equal 1, result.dig("config", "matched_count")
    assert_equal 4, result.dig("config", "option_count")
    assert_equal "ok", report("kernel_build_config", path, offset: 1, limit: 1).dig("config", "entries", 0, "value")
    assert_raises(Rea::Error) { report("kernel_build_config", path, max_entries: 2) }
    assert_raises(Rea::Error) { report("kernel_build_config", path, max_config_bytes: 64) }
    File.binwrite(path, prefix + Zlib.gzip("invalid") + "IKCFG_ED")
    assert_equal "malformed", report("kernel_build_config", path).dig("config", "status")
    File.binwrite(path, prefix + Zlib.gzip(config).byteslice(0, 10))
    assert_equal "incomplete", report("kernel_build_config", path).dig("config", "status")
  end

  private

  def blob(type, value)
    bytes = value.is_a?(String) ? value : JSON.generate(value)
    sha = Digest::SHA256.hexdigest(bytes)
    write("blobs/sha256/#{sha}", bytes)
    { mediaType: "application/vnd.oci.image.#{type}", digest: "sha256:#{sha}", size: bytes.bytesize }
  end

  def tar(files)
    buffer = StringIO.new("".b)
    Gem::Package::TarWriter.new(buffer) do |archive|
      files.each do |name, data|
        archive.add_file_simple("./#{name}", 0644, data.bytesize) { |file| file.write(data) }
      end
    end
    buffer.string
  end

  def ar(members)
    result = "!<arch>\n".b
    members.each do |name, data|
      result << "%-16s%-12d%-6d%-6d%-8s%-10d`\n" % [name + "/", 0, 0, 0, "100644", data.bytesize]
      result << data
      result << "\n" if data.bytesize.odd?
    end
    result
  end
end
