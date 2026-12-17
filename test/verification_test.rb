require "test_helper"
require_relative "../lib/rea/verification"

class VerificationTest < ActiveSupport::TestCase
  setup do
    @left = inventory("left", "hello")
    @right = inventory("right", "world")
    @same = inventory("same", "hello")
    @different = Rea::Views.compare(@left, @right)
    @equal = Rea::Views.compare(@left, @same)
    @rows = [@left, @same, @right, @different, @equal]
  end

  test "replays only retained JSON and preserves claim order in the evidence parameters" do
    claims = [claim(@equal, "z"), claim(@different, "a")]
    record = verify(claims)
    result = record["normalized_result"]
    assert_equal "fail", result["status"]
    assert_equal %w[fail pass], result.dig("claims", "items").map { |item| item["status"] }
    assert_equal %w[z a], record.dig("parameters", "claim_ids")
    assert_equal result, verify(claims.reverse)["normalized_result"]
    assert_equal @rows.map { |r| r["evidence_id"] }.sort, record["evidence_links"]
    assert_equal record, Rea::Evidence.verify!(record)
    assert_nil Rea::Verification.question(record)
  end

  test "repeated observations and missing authority remain unknown" do
    copy = @left.merge("confidence" => "derived")
    copy["evidence_id"] = Rea::Evidence.id(copy)
    comparisons = [Rea::Views.compare(@left, @left), Rea::Views.compare(@left, copy)]
    rows = [@left, copy, *comparisons]
    record = verify(comparisons.map.with_index { |r, i| claim(r, "id#{i}") }, rows)
    result = record["normalized_result"]
    assert_equal "unknown", result["status"]
    assert_equal 2, result.dig("summary", "unknown")
    assert_equal %w[id0 id1], result.dig("recommended_probes", 0, "claim_ids")
    assert_equal [record["evidence_id"]], Rea::Verification.question(record)["supporting_evidence_ids"]
  end

  test "residual questions block a pass without hiding a confirmed difference" do
    records = @rows.to_h { |r| [r["evidence_id"], r] }
    unknowns = []
    request = { "question" => "Is this complete?", "domain" => "coverage", "severity" => "high",
      "supporting_evidence_ids" => [@left["evidence_id"]] }
    issue = Rea::Unknowns.call("record_unknown", request, unknowns, records)
    result = verify([claim(@equal), claim(@different, "two")], records.values, unknowns)["normalized_result"]
    assert_equal %w[unknown fail], result.dig("claims", "items").map { |r| r["status"] }
    assert_equal [issue["unknown_id"]], result.dig("recommended_probes", 0, "unknown_ids")
    assert_equal "fail", result["status"]
  end

  test "upstream comparison shape replays manifests and catches an unsupported unchanged assertion" do
    data = { "status" => "unchanged", "left_manifest_id" => manifest(@left), "right_manifest_id" => manifest(@right),
      "changes" => [], "summary" => { "unchanged" => 1, "added" => 0, "removed" => 0, "changed" => 0, "unknown" => 0, "contradiction" => 0 } }
    ids = [@left, @right].map { |r| r["evidence_id"] }
    record = Rea::Evidence.create(Rea::Families::SUBJECT, "compare_artifacts", data, provider: Rea::Families::PROVIDER,
      predicate_type: "rea.artifact-comparison", authority: "analyst-inference", links: ids,
      parameters: { "left_evidence_ids" => [ids.first], "right_evidence_ids" => [ids.last] })
    assert_equal "unknown", verify([claim(record)], @rows + [record]).dig("normalized_result", "status")
    data["right_manifest_id"] = data["left_manifest_id"]
    record["evidence_id"] = Rea::Evidence.id(record)
    assert_raises(Rea::Error) { verify([claim(record)], @rows + [record]) }
  end

  test "invalid or incomplete claims cannot establish equivalence" do
    assert_raises(Rea::Error) { verify([]) }
    assert_raises(Rea::Error) { verify([claim(@equal), claim(@equal, "two")]) }
    assert_raises(Rea::Error) { verify([claim(@equal), claim(@different)]) }
    assert_raises(Rea::Error) { verify([claim(@left)]) }
    assert_raises(Rea::Error) { verify([claim(@equal, "a\nb")]) }
    assert_raises(Rea::Error) { verify([claim(@equal)], [@equal]) }
    assert_raises(Rea::Error) { verify([claim(@equal).merge("dimension" => "identity")]) }
    @different["normalized_result"]["rows"].clear
    @different["evidence_id"] = Rea::Evidence.id(@different)
    assert_raises(Rea::Error) { verify([claim(@different)]) }
  end

  private

  def inventory(name, content)
    graph = Rea::Inventory.new
    graph.add(".", content, "file", false)
    source = graph.evidence(Rea::Evidence.subject(name, Digest::SHA256.hexdigest(content), "file"))
    source["parameters"]["input_path"] = name
    source["evidence_id"] = Rea::Evidence.id(source)
    source
  end

  def manifest(record) = record.dig("normalized_result", "manifest", "manifest_id")

  def claim(record, id = "one")
    { "claim_id" => id, "title" => "test", "kind" => "structural-artifact", "dimension" => "overall",
      "comparison_evidence_id" => record["evidence_id"] }
  end

  def verify(claims, rows = @rows, unknowns = [])
    Rea::Verification.call("verify_reconstruction", "specification" => { "name" => "Static", "claims" => claims },
      "evidence_bundle" => Rea::Evidence.bundle(rows, unknowns))
  end
end
