require "test_helper"

class InvestigationWorkflowTest < ActiveSupport::TestCase
  def claim(id)
    { "specification" => { "name" => "Release check", "claims" => [{ "claim_id" => "sources", "title" => "Same sources",
      "kind" => "structural-artifact", "dimension" => "overall", "comparison_evidence_id" => id }] } }
  end

  test "a repeated unknown creates one question and a portable evidence chain" do
    session = Rea::Session.new(absolute: true)
    source = session.call("inspect_artifact", path: write("source.txt", "same"), detail: "complete")
    comparison = session.call("compare_artifacts", left: source, right: source)
    2.times do
      result = session.call("verify_reconstruction", claim(comparison["evidence_id"]))
      assert_equal "unknown", result.dig("normalized_result", "status")
    end
    bundle = session.call("get_evidence_bundle", {})
    assert_equal "reconstruction-verification", bundle["unknowns"].sole["domain"]
    assert_equal 1, Rea::Evidence.records(bundle).unknowns.size
    assert_equal 0, session.call("get_evidence_bundle", detail: "summary")["missing_direct_links"]
  end

  test "independent observations survive bundle export, source removal and reimport" do
    session = Rea::Session.new
    records = %w[left right].map do |name|
      path = write(name, "same")
      record = session.call("inspect_artifact", path: path)
      File.unlink(path)
      record
    end
    pair = session.call("compare_artifacts", left: records.first, right: records.last)
    path = File.join(@dir, "check.json")
    session.call("export_evidence_bundle", path: path)
    reopened = Rea::Session.new
    reopened.import(path)
    result = reopened.call("verify_reconstruction", claim(pair["evidence_id"]))
    assert_equal "pass", result.dig("normalized_result", "status")
    assert_empty reopened.call("get_evidence_bundle", {})["unknowns"]
  end

  test "web export retains the input and accepts a retained summary" do
    session = Rea::Session.new(absolute: true)
    capture = Rea::Evidence.create(Rea::Unknowns::SUBJECT, "capture_browser_scenario", {
      "events" => { "items" => [] }, "limitations" => [],
      "completeness" => { "status" => "complete", "equality_eligible" => true, "missing_sections" => [], "truncated_sections" => [] }
    })
    assert_raises(Rea::Error) { session.call("export_web_scripts", capture: capture, output_directory: "relative") }
    assert_raises(Rea::Error) { session.call("export_web_scripts", capture_path: "relative", output_directory: File.join(@dir, "new")) }
    session.call("export_web_scripts", capture: capture, output_directory: File.join(@dir, "first"))
    summary = session.call("inspect_analysis_view", source: capture, view: { "kind" => "summary" })
    ref = { "kind" => "retained-evidence", "evidence_id" => summary["evidence_id"] }
    item = session.call("export_web_scripts", capture: ref, output_directory: File.join(@dir, "second"))
    assert_equal [capture["evidence_id"]], item["evidence_links"]
    assert_equal ["manifest.json"], Dir.children(File.join(@dir, "second"))
    assert_equal 0, session.call("get_evidence_bundle", detail: "summary")["missing_direct_links"]
  end
end
