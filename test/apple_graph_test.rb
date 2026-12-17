require_relative "test_helper"

class AppleGraphTest < ActiveSupport::TestCase
  HEADER = [0xfeedfacf, 0x100000c, 0, 2, 0, 0, 0, 0].pack("V*").freeze

  def project(*records)
    evidence = Rea::Session.new(absolute: true).call("project_apple_application_graph", inventory_evidence: records)
    result = Rea::Evidence.verify!(evidence).fetch("normalized_result")
    assert_equal records.map { |r| r["evidence_id"] }.sort, evidence["evidence_links"]
    assert_equal "aap_#{Rea::Evidence.digest(result.except('projection_id'))}", result.fetch("projection_id")
    result
  end

  test "projects retained inspection after the original bundle moves" do
    write("Demo.app/Contents/Info.plist", "metadata")
    write("Demo.app/Contents/MacOS/Demo", HEADER)
    write("Demo.app/Contents/Helpers/worker", "helper")
    write("Demo.app/Contents/Library/LaunchAgents/task.plist", "agent")
    write("Demo.app/Contents/Library/LoginItems/Background.app/Contents/Info.plist", "login")
    write("Demo.app/Contents/_CodeSignature/CodeResources", "signing")
    path = File.join(@dir, "Demo.app")
    source = inspect_path(path, operation: "inspect_artifact")
    File.rename(path, File.join(@dir, "moved"))
    report = project(source)
    assert_equal ["."], report["application_roots"]
    assert_equal ["macos"], report["platforms"]
    assert_equal %w[application login-item], report["bundles"].pluck("role")
    assert_equal ["Contents/MacOS/Demo"], report.dig("bundles", 0, "executable_candidates")
    assert_equal ["Contents/_CodeSignature/CodeResources"], report.dig("bundles", 0, "signing_paths")
    assert_equal "agent", report.dig("components", "launchd_plists", 0, "domain")
    assert_equal "Contents/Helpers/worker", report.dig("components", "helpers", 0, "path")
  end

  test "keeps app scopes separate in ZIP inventories and excludes sidecars" do
    root = "One.app/Contents"
    version = "#{root}/Frameworks/Flutter.framework/Versions/A"
    data = zip("#{root}/Resources/main.js" => "export default 1", "#{version}/Flutter" => HEADER,
      "#{version}/Resources/Info.plist" => "framework", "Two.app/Contents/MacOS/Two" => HEADER,
      "__MACOSX/Hidden.app/Contents/Info.plist" => "sidecar", "README" => "outside")
    source = inspect_path(write("apps.zip", data), operation: "inventory_artifact")
    report = project(source)
    assert_equal %w[One.app Two.app], report["application_roots"]
    assert_equal %w[flutter javascript native], report["runtime_families"]
    assert_equal "#{version}/Resources/Info.plist", report.dig("bundles", 1, "info_plist_path")
    assert_equal "flutter-convention", report.fetch("bridge_candidates").sole.fetch("basis")
    assert_equal "complete-within-inventory", report.dig("coverage", "status")
    assert report["limitations"].any? { |limit| limit.include?("AppleDouble") }
  end

  test "resolves a retained summary back to its full inventory" do
    write("Mini.app/Info.plist", "metadata")
    session = Rea::Session.new(absolute: true)
    summary = session.call("inspect_artifact", path: File.join(@dir, "Mini.app"), detail: "summary")
    ref = { "kind" => "retained-evidence", "evidence_id" => summary.dig("summary", "evidence_id") }
    item = session.call("project_apple_application_graph", inventory_evidence: [ref])
    assert_equal [summary.dig("delivery", "source", "evidence_id")], item["evidence_links"]
    assert_equal ["ios"], item.dig("normalized_result", "platforms")
    assert_equal 0, session.call("get_evidence_bundle", detail: "summary")["missing_direct_links"]
  end

  test "joins matching pages and rejects changed content, incomplete pages and mixed roots" do
    write("Shallow.app/Info.plist", "metadata")
    write("Shallow.app/App", HEADER)
    record = inspect_path(File.join(@dir, "Shallow.app"), operation: "inventory_artifact")
    pages = 2.times.map do |index|
      page = record.deep_dup
      graph = page["normalized_result"]
      %w[nodes occurrences edges].each do |key|
        graph[key] = graph[key].select.with_index { |_, i| i % 2 == index }
      end
      page["evidence_id"] = Rea::Evidence.id(page)
      page
    end
    assert_equal ["ios"], project(*pages)["platforms"]
    assert_raises(Rea::Error) { project(pages.first) }
    assert_raises(Rea::Error) { project(record.merge("parameters" => {})) }
    write("Other.app/Info.plist", "different")
    other = inspect_path(File.join(@dir, "Other.app"), operation: "inventory_artifact")
    assert_raises(Rea::Error) { project(record, other) }
    record.dig("normalized_result", "occurrences", 1)["logical_path"] = "different"
    record["evidence_id"] = Rea::Evidence.id(record)
    assert_raises(Rea::Error) { project(record) }
  end

  test "bounds candidate output while counting every eligible pair" do
    data = 160.times.flat_map do |i|
      [["App.app/Contents/Resources/page#{i}.js", "export default 1"], ["App.app/Contents/MacOS/Example#{i}", HEADER]]
    end.to_h
    source = inspect_path(write("large.zip", zip(data)), operation: "inventory_artifact")
    report = project(source)
    coverage = report["bridge_candidate_coverage"]
    assert_equal "partial", report.dig("coverage", "status")
    assert_equal 25_600, coverage["total_candidates"]
    assert_operator coverage["omitted_candidates"], :>, 0
    assert_operator JSON.generate(report["bridge_candidates"]).bytesize, :<=, 2 << 20
    assert_equal 160, report.dig("components", "javascript").size
  end
end
