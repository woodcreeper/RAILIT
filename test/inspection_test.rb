require_relative "test_helper"

class InspectionTest < ActiveSupport::TestCase
  test "JavaScript inspection identifies a follow-up without running the syntax analyzer" do
    path = write("main.js", "export const foo = 1")
    record = Rea::Session.new.call("inspect_artifact", path: path)
    result = Rea::Evidence.verify!(record)["normalized_result"]
    step = result["substeps"].first
    assert_equal "ev_7b7ac3249af85bd5499a76d1c339e6a02be2f7b689990857b09b516c4dede0de", step["evidence_id"]
    assert_equal "aih_6ab73c3b7d82125ce68c93615e552d6a308ad092d01e2a8121e466236ef65256", result.dig("hypotheses", 0, "hypothesis_id")
    assert_equal "aib_f256df882525157051b3d62b7fa425f470b1de7d73bd632fc5a8af976e78b091", result.dig("unexplored_branches", 0, "branch_id")
    assert_equal [step["evidence_id"]], record["evidence_links"]
    assert_equal "analyze_javascript_application", result.dig("next_probes", 0, "operation")
    refute result.key?("modules")
  end

  test "explicit inspection keeps inputs, counts, graph and inspection commitment consistent" do
    dir = File.dirname(write("notes/a.js", "const important = true"))
    write("notes/b.js", "const archived = false")
    record = Rea::Session.new.call("inspect_artifact", path: dir, integrity_policy: "fail")
    result = record["normalized_result"]
    assert_equal({ "input_path" => dir, "integrity_policy" => "fail" }, record["parameters"])
    assert_equal "ai_#{Rea::Evidence.digest(result.except('inspection_id'))}", result["inspection_id"]
    assert_equal 1, result.dig("coverage", "next_probes_retained")
    assert_equal Rea::Views.inventory(record)["manifest"], result.dig("observations", 0, "value")
    assert_raises(Rea::Error) { inspect_path(dir, operation: "inspect_artifact", integrity_policy: "ignore") }
  end

  test "archive suggestions depend on actual members" do
    path = write("addon.zip", zip("extension.vsixmanifest" => "<PackageManifest/>"))
    session = Rea::Session.new
    session.call("open_binary", path: path)
    record = session.call("inspect_artifact", {})
    assert_equal({}, record["parameters"])
    refute record.key?("caller_input_path")
    assert_equal "inspect_vsix_package", record.dig("normalized_result", "next_probes", 0, "operation")
    generic = write("generic.vsix", zip("notes.txt" => "ordinary package"))
    assert_empty session.call("inspect_artifact", path: generic).dig("normalized_result", "next_probes")
  end

  test "comparison inventories local sources and can replay from retained and saved evidence" do
    session = Rea::Session.new(absolute: true)
    left = { "kind" => "path", "path" => File.dirname(write("before/note.txt", "draft")) }
    right = { "kind" => "path", "path" => write("after.zip", zip("note.txt" => "final")), "integrity_policy" => "fail" }
    comparison = session.call("compare_artifacts", left: left, right: right)
    assert_equal({ "changed" => 1 }, comparison.dig("normalized_result", "counts"))
    bundle = session.call("get_evidence_bundle", {})
    inventories = bundle["records"].select { |record| record["operation"] == "inventory_artifact" }
    assert_equal 2, inventories.size
    assert_equal comparison["evidence_links"].sort, inventories.pluck("evidence_id").sort
    before, after = comparison["evidence_links"]
    saved = write("bundle.json", JSON.generate(bundle))
    replay = session.call("compare_artifacts", left: { kind: "retained-evidence", evidence_id: before },
      right: { kind: "evidence-file", path: saved, evidence_id: after })
    assert_equal comparison, replay
  end

  test "invalid comparison leaves no partial inventory in the session" do
    session = Rea::Session.new(absolute: true)
    left = { kind: "path", path: write("note.txt", "draft") }
    [left.merge(path: "relative"), left.merge(integrity_policy: "ignore")].each do |right|
      assert_raises(Rea::Error) { session.call("compare_artifacts", left: left, right: right) }
    end
    assert_empty session.call("get_evidence_bundle", {})["records"]
  end
end
