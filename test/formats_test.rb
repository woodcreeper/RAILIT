require_relative "test_helper"

class FormatsTest < ActiveSupport::TestCase
  setup { @session = Rea::Session.new }

  def inspect_format(format, path, **options)
    evidence = @session.call("inspect_#{format}", { path: path }.merge(options))
    assert_equal evidence, Rea::Evidence.verify!(evidence)
    evidence.fetch("normalized_result")
  end

  test "Maven preserves parent inheritance, unresolved properties and imported BOM declarations" do
    pom = write("pom.xml", <<~XML)
      <project xmlns="http://maven.apache.org/POM/4.0.0">
        <parent><groupId>org</groupId><artifactId>parent</artifactId><version>1</version><relativePath/></parent>
        <artifactId>demo</artifactId><version>${revision}${changelist}</version>
        <properties><repo>https://me:secret@example.test/repo</repo></properties>
        <dependencyManagement><dependencies><dependency>
          <groupId>org</groupId><artifactId>bom</artifactId><version>1</version>
          <type>pom</type><scope>import</scope>
        </dependency></dependencies></dependencyManagement>
      </project>
    XML
    report = inspect_format("maven_gradle_metadata", pom)
    assert_nil report.dig("coordinates", "group_id")
    assert report.dig("parent", "relative_path_declared")
    assert report.dig("dependency_management", 0, "bom_import")
    assert_equal %w[parent.group_id ${revision} ${changelist}], report["unresolved"].pluck("reference")
    assert_equal "https://example.test/repo", report.dig("properties", 0, "value")
    assert report.dig("properties", 0, "value_credentials_redacted")
    refute_includes JSON.generate(report), "secret"
  end

  test "Gradle separates requested categories, constraints and redirect metadata" do
    path = write("demo.module", JSON.generate(
      formatVersion: "1.1", component: { group: "org", module: "demo", version: "2" },
      variants: [{ name: "api", attributes: { "org.gradle.category" => "platform" },
        "available-at" => { url: "https://u:p@example.test/demo.module" },
        dependencies: [{ group: "org", module: "app", attributes: { "org.gradle.category" => "library" },
          version: { requires: "2.+", rejects: ["2.1"] } }],
        dependencyConstraints: [{ group: "org", module: "dep", version: { strictly: "[1,2[" } }] }]
    ))
    report = inspect_format("maven_gradle_metadata", path, report_limits: { "dependency_rows" => 2 })
    row = report["dependencies"].first
    assert row["platform"]
    assert_equal "library", row["requested_category"]
    assert_equal "dynamic", row["version_kind"]
    assert_equal ["2.1"], row.dig("gradle_version", "rejects")
    assert_equal "range", report.dig("dependency_management", 0, "version_kind")
    assert_nil report.dig("gradle", "component_metadata")
    assert_equal "https://example.test/demo.module", report.dig("gradle", "variants", 0, "available_at", "url")
    assert_raises(Rea::Error) { inspect_format("maven_gradle_metadata", path, report_limits: '{"dependency_rows":1}') }
    assert_raises(Rea::Error) { inspect_format("maven_gradle_metadata", path, report_limits: { "unknown" => 1 }) }
  end

  test "metadata rejects DTDs, malformed documents and duplicate keys" do
    [
      '<!DOCTYPE project><project><artifactId>x</artifactId></project>',
      '<project><artifactId>x</artifactId><artifactId>y</artifactId></project>',
      '{"formatVersion":"1.1","variants":[],"variants":[]}', '{"formatVersion":"1.1","variants":[1]}',
      '{"formatVersion":"1.1","component":{"group":false}}', '<project>', '{}', ''
    ].each do |text|
      assert_raises(Rea::Error) { inspect_format("maven_gradle_metadata", write("metadata", text)) }
    end
  end

  test "NuGet selects OPC manifest locally, groups dependencies and redacts URLs" do
    rels = <<~XML
      <Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
        <Relationship Type="http://schemas.microsoft.com/packaging/2010/07/manifest" Target="https://me:secret@example.test/demo.nuspec" TargetMode="External" />
        <Relationship Type="http://schemas.microsoft.com/packaging/2010/07/manifest" Target="/metadata/./demo.nuspec" />
      </Relationships>
    XML
    nuspec = <<~XML
      <package><metadata>
        <id>Demo</id><version>1.0</version><developmentDependency>true</developmentDependency>
        <repository type="git" url="https://me:secret@example.test/repo"/>
        <dependencies><group targetFramework="net8.0"><dependency id="Demo.Core" version="[1,2)" /></group></dependencies>
      </metadata></package>
    XML
    path = write("demo.nupkg", zip("_rels/.rels" => rels, "metadata/demo.nuspec" => nuspec, "lib/net8.0/foo.dll" => "stub"))
    report = inspect_format("nuget_nupkg", path)
    assert_equal "opc-relationship", report.dig("nuspec", "source")
    assert_equal "Demo", report.dig("identity", "id")
    assert report.dig("identity", "development_dependency")
    assert_equal "net8.0", report.dig("dependency_groups", 0, "target_framework")
    assert_equal "[1,2)", report.dig("dependency_groups", 0, "dependencies", 0, "version")
    assert_equal %w[opc unknown lib], report["contents"].pluck("role")
    refute_includes JSON.generate(report), "secret"
    assert_raises(Rea::Error) { inspect_format("nuget_nupkg", path, max_nuspec_bytes: 1) }
    assert_raises(Rea::Error) { inspect_format("nuget_nupkg", path, max_entries: 2) }
  end

  test "VSIX reports both manifests, resolves entry points and hashes bounded members" do
    manifest = '<PackageManifest><Metadata><Identity Id="org.demo" Publisher="org" Version="1"/></Metadata></PackageManifest>'
    package = JSON.generate(name: "demo", publisher: "org", version: "2", activationEvents: ["*", "onCommand:demo"],
      main: "./out", browser: "web", contributes: { commands: [{ command: "demo", title: "%name%" }] })
    wasm = "\0asm\1\0\0\0"
    path = write("demo.vsix", zip("extension.vsixmanifest" => manifest, "extension/package.json" => package,
      "extension/package.nls.json" => '{"name":"Demo"}', "extension/out/index.js" => "", "extension/web.js" => "",
      "extension/example.wasm" => wasm))
    report = inspect_format("vsix_package", path)
    assert_equal ["version"], report["identity_disagreements"].pluck("field")
    assert_equal [true, false], report["activation_events"].pluck("eager")
    assert_equal "Demo", report.dig("contributes", "commands", 0, "default_title")
    assert_equal "extension/out/index.js", report.dig("entry_points", "main", "path")
    assert_equal "extension/web.js", report.dig("entry_points", "browser", "path")
    assert_equal Digest::SHA256.hexdigest(wasm), report.dig("interesting_members", 0, "sha256")
    assert_equal "observed", report.dig("interesting_members", 0, "classification")
    bounded = inspect_format("vsix_package", path, max_member_bytes: 2)
    assert_nil bounded.dig("interesting_members", 0, "sha256")
    assert_raises(Rea::Error) { inspect_format("vsix_package", path, max_manifest_bytes: 20) }
    assert_raises(Rea::Error) { inspect_format("vsix_package", path, max_entries: 0) }
  end

  test "packages retain their inventories when a manifest is missing or malformed" do
    path = write("broken.zip", zip("a.nuspec" => "<package>", "extension/package.json" => "["))
    nuget = inspect_format("nuget_nupkg", path)
    assert_nil nuget["identity"]
    assert_equal 9, nuget.dig("coverage", "examined_nuspec_bytes")
    vsix = inspect_format("vsix_package", path)
    assert_nil vsix["package_identity"]
    assert_nil vsix["vsix_identity"]
    assert_equal 2, vsix.dig("coverage", "entries")
    assert_raises(Rea::Error) { inspect_format("vsix_package", write("invalid.vsix", "PK\3\4")) }
  end

  test "wheels parse metadata and stream file digests within the RECORD verification budget" do
    data = "sample" * 30_000
    digest = Digest::SHA256.base64digest(data).tr("+/", "-_").delete("=")
    path = write("demo-1.0-py3-none-any.whl", zip(
      "demo/main.py" => data, "demo/other.py" => "?", "missing.py" => "x",
      "demo-1.0.dist-info/METADATA" => "Name: demo\nRequires-Dist: core\nRequires-Dist: cli\n\nRequires-Dist: body\n",
      "demo-1.0.dist-info/WHEEL" => "Tag: py3-none-any\nRoot-Is-Purelib: true\n",
      "demo-1.0.dist-info/entry_points.txt" => "[console_scripts]\ndemo = demo.main:start\n",
      "demo-1.0.dist-info/RECORD" => "demo/main.py,sha256=#{digest},#{data.bytesize}\ndemo/other.py,sha256=bad,1\nmissing.py,sha256=bad,2\nabsent,,\ndemo-1.0.dist-info/RECORD,,\n"
    ))
    report = inspect_format("python_wheel", path)
    assert_equal ["py3"], report.dig("filename", "python_tags")
    assert_equal %w[core cli], report.dig("metadata", "requires_dist")
    assert report.dig("wheel", "root_is_purelib")
    assert_equal "demo.main:start", report.dig("entry_points", 0, "value")
    assert_equal ["absent"], report.dig("record", "rows_without_member")
    assert_equal %w[verified hash-mismatch size-mismatch], report["contents"].first(3).pluck("record")
    assert_equal data.bytesize + 1, report.dig("coverage", "verified_bytes")
    bounded = inspect_format("python_wheel", path, max_verified_bytes: 1)
    assert_equal "partial", bounded.dig("coverage", "status")
    assert_equal 1, bounded.dig("coverage", "verified_bytes")
    assert_equal "not-verified", bounded.dig("contents", 0, "record")
    assert_equal 0, inspect_format("python_wheel", path, max_verified_bytes: 0).dig("coverage", "verified_bytes")
    assert_raises(Rea::Error) { inspect_format("python_wheel", path, max_metadata_bytes: 10) }
  end
end
