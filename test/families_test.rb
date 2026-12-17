require "test_helper"

class FamiliesTest < ActiveSupport::TestCase
  setup do
    @session = Rea::Session.new(absolute: true)
    @a = inspect_file("one.dat", "same")
    @b = inspect_file("two.dat", "other")
    write("docs/first", "same")
    write("docs/second", "other")
    @folder = @session.call("inspect_artifact", path: File.join(@dir, "docs"), detail: "complete")
  end

  def inspect_file(name, bytes)
    @session.call("inspect_artifact", path: write(name, bytes), detail: "complete")
  end

  def ref(record) = { "kind" => "retained-evidence", "evidence_id" => record.fetch("evidence_id") }

  def cluster(*records, **options)
    members = records.map.with_index { |record, i| { "label" => "entry #{i}", "evidence" => record } }
    report = @session.call("cluster_artifacts", { members: members, detail: "complete" }.merge(options))
    Rea::Evidence.verify!(report).fetch("normalized_result")
  end

  test "page exact root families without paginating away the content index" do
    result = cluster(@a, ref(@a), @b, @b, shared_member_minimum: 2, limit: 1)
    assert_equal "partitioned", result["status"]
    assert_equal 2, result.dig("summary", "families")
    assert_equal 1, result["families"].length
    assert_equal 2, result["shared_members"].size
    following = cluster(@a, ref(@a), @b, @b, shared_member_minimum: 2, limit: 1, offset: 1)
    refute_equal result["families"], following["families"]
    assert_equal result["shared_members"], following["shared_members"]
    assert_empty following["unique_members"]
    assert_equal 1, cluster(@a, @a, @b)["partially_shared_members"].length
  end

  test "mixed scopes and directories never prove byte identity at the root" do
    result = cluster(@a, @folder)
    assert_equal "unknown", result["status"]
    assert_equal 2, result["unplaced_members"].length
    assert_nil result.dig("summary", "unique_members")
    result = cluster(@folder, @folder, @a, shared_member_minimum: 2)
    assert_equal "partial", result["status"]
    assert_empty result["families"]
    assert_equal 2, result["shared_members"].size
    assert_equal 2, result.dig("summary", "members_without_byte_root_digest")
    assert_equal "incomparable-coverage-scope", result["unplaced_members"].sole["reason"]
  end

  test "summary sources and assembly budgets" do
    summary = @session.call("inspect_analysis_view", source: ref(@a), view: { "kind" => "summary" })
    assert_equal 1, cluster(ref(summary), ref(@a))["families"].size
    assert_raises(Rea::Error) { cluster(@a) }
    assert_raises(Rea::Error) { cluster(@a, @b, max_index_nodes: 1) }
    assert_raises(Rea::Error) { cluster(@a, @b, max_working_bytes: 32) }
    assert_raises(Rea::Error) { cluster(@a, @b, @folder, max_members: 2) }
    assert_raises(Rea::Error) { cluster(@a, @b.merge("parameters" => {})) }
  end

  test "artifact differences stay candidates and require both linked sources" do
    comparison = @session.call("compare_artifacts", left: ref(@a), right: ref(@b))
    result = @session.call("find_changed_behavior", comparisons: [ref(comparison)])
    report = Rea::Evidence.verify!(result).fetch("normalized_result")
    assert_equal "unknown", report["behavior_status"]
    assert_equal 1, report.dig("summary", "static_candidates")
    assert_equal 0, report.dig("summary", "observed_changes")
    assert_equal "artifact:.", report.dig("findings", "items", 0, "dimension")
    assert_includes result["evidence_links"], @a["evidence_id"]
    assert_includes result["evidence_links"], @b["evidence_id"]
    assert_raises(Rea::Error) { @session.call("find_changed_behavior", comparisons: [comparison, comparison]) }
    assert_raises(Rea::Error) { Rea::Session.new.call("find_changed_behavior", comparisons: [comparison]) }
  end

  test "inline sources keep their inventory links across sessions" do
    @session = Rea::Session.new(absolute: true)
    cluster(@a, @b)
    bundle = @session.call("get_evidence_bundle", {})
    assert_equal 5, Rea::Evidence.records(bundle).size
    assert_equal 0, @session.call("get_evidence_bundle", detail: "summary")["missing_direct_links"]
    comparison = @session.call("compare_artifacts", left: ref(@a), right: ref(@b))
    reopened = Rea::Session.new
    reopened.call("compare_artifacts", left: @a, right: @b)
    reopened.call("find_changed_behavior", comparisons: [ref(comparison)])
    assert_equal 0, reopened.call("get_evidence_bundle", detail: "summary")["missing_direct_links"]
  end

  test "an invalid substep link cannot partially populate the session" do
    @session = Rea::Session.new
    bad = @b.merge("evidence_links" => @a["evidence_links"])
    bad["evidence_id"] = Rea::Evidence.id(bad)
    assert_raises(Rea::Error) { cluster(@a, bad) }
    assert_empty @session.call("get_evidence_bundle", {}).fetch("records")
  end

  test "a new manifest digest cannot make two distinct hashes share a node ID" do
    altered = @b.dig("normalized_result", "substeps", 0, "evidence").deep_dup
    graph = altered.fetch("normalized_result")
    manifest = graph.fetch("manifest")
    manifest["root_artifact_id"] = graph.fetch("nodes").sole["artifact_id"] = Rea::Views.inventory(@a).dig("manifest", "root_artifact_id")
    manifest["graph_sha256"] = Rea::Evidence.digest(graph.slice("nodes", "occurrences", "edges", "integrity_contradictions"))
    manifest["manifest_id"] = "agm_#{Rea::Evidence.digest(manifest.slice("root_artifact_id", "graph_sha256"))}"
    altered["evidence_id"] = Rea::Evidence.id(altered)
    assert_raises(Rea::Error) { cluster(@a, altered) }
  end
end
