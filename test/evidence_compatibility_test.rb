require_relative "test_helper"

class EvidenceCompatibilityTest < ActiveSupport::TestCase
  setup do
    @session = Rea::Session.new
    @path = write("bytes", "abcdefghij" * 60)
    @first = @session.call("inspect_byte_entropy", path: @path, block_size: 256, offset: 6, length: 513)
    @id = @first["evidence_id"]
  end

  test "window boundaries and empty files retain REA's zero-size limitation" do
    result = @first["normalized_result"]
    assert_equal 3.3219, result["file_entropy"]
    assert_equal [6, 262, 518], result["blocks"].pluck("offset")
    assert_equal [256, 256, 1], result["blocks"].pluck("length")
    assert_equal [{ "offset" => 518, "length" => 1, "classification" => "low" }], result["runs"]
    assert_empty Rea::Entropy.inspect_file(@path, offset: 600).dig("normalized_result", "blocks")
    empty = Rea::Entropy.inspect_file(write("empty", ""))
    assert_equal 4, empty["limitations"].length
    assert_equal empty["limitations"], empty.dig("normalized_result", "limitations")
    assert_raises(Rea::Error) { Rea::Entropy.inspect_file(@path, offset: 1.5) }
    assert_raises(Rea::Error) { Rea::Entropy.inspect_file(@path, length: -1) }
  end

  test "selection defaults to eight records and summary only pages on request" do
    9.times { |i| @session.call("inspect_byte_entropy", path: @path, offset: i) }
    selected = @session.call("get_evidence_bundle", detail: "records")
    assert_equal "evidence-record-selection", selected["kind"]
    assert_equal 8, selected["next_offset"]
    assert_equal 8, selected["records"].size
    summary = @session.call("get_evidence_bundle", detail: "summary")
    refute_includes summary, "page"
    assert_equal 10, summary["matching_records"]
    assert_equal "different-operation", summary.dig("records", 0, "native_dossier", "reason")
    assert_equal [], @session.call("get_evidence_bundle", detail: "records", offset: 11)["records"]
    assert_raises(Rea::Error) { @session.call("get_evidence_bundle", detail: "complete", filters: {}) }
  end

  test "closure follows retained citations and distinguishes missing links across pages" do
    missing = "ev_#{"d" * 64}"
    child = Rea::Evidence.create(@first["subject"], "child", {}, links: [@id, @id, missing])
    parent = Rea::Evidence.create(@first["subject"], "parent", {}, links: [child["evidence_id"]])
    rows = [parent, child, @first]
    filtered = { "operation" => "parent" }
    detail = Rea::Discovery.call(rows, detail: "links", filters: filtered, traversal: "retained-closure")
    assert_equal "incomplete", detail["retained_closure"]
    assert_equal 3, detail["examined_records"]
    assert_equal({ "total" => 3, "retained" => 2, "missing" => 1 }, detail["links"])
    assert_equal [missing], detail["rows"].pluck("linked_evidence_id")
    refs = Rea::Discovery.call(rows, detail: "links", linked_evidence_id: @id)
    assert_equal [child["evidence_id"]], refs["rows"].pluck("evidence_id")
    assert_nil refs["retained_closure"]
    summary = Rea::Discovery.call(rows, detail: "summary", limit: 1)
    assert_equal 3, summary["direct_links"]
    assert_equal 1, summary["missing_direct_links"]
    assert_raises(Rea::Error) { Rea::Discovery.call(rows, detail: "records", link_status: "all") }
  end

  test "profile commitment and provider must both match when importing historical evidence" do
    commitment = { "provider" => @first["provider"], "parameters" => { "mode" => "default" } }
    profile = commitment.merge("digest" => Rea::Evidence.digest(commitment))
    record = @first.merge("analysis_profile" => profile)
    record["evidence_id"] = Rea::Evidence.id(record)
    assert_equal record, Rea::Evidence.verify!(record)
    assert_equal 1, Rea::Discovery.call([record], detail: "summary", filters: { "analysis_profile_digest" => profile["digest"] })["matching_records"]
    profile["parameters"]["mode"] = "changed"
    record["evidence_id"] = Rea::Evidence.id(record)
    assert_raises(Rea::Error) { Rea::Evidence.verify!(record) }
    assert_raises(Rea::Error) { Rea::Evidence.verify!(@first.merge("extra" => true)) }
  end

  test "roundtrip a verified question, repeat import and inspect both history and head" do
    question = @session.call("record_unknown", domain: "demo", severity: "low", question: "Why?")
    assert_equal "unk_3110c41fb6063218bd90a7c4dc80f645611a7ea01ea4bcb53a210075b7785903", question["unknown_id"]
    assert_equal "e81f271abe0bb47409fc8684a5c317b706135fbf8b12feebe83efaedd3f4ab20", question["revision_digest"]
    answer = update(question, "supporting_evidence_ids" => [@id], "status" => "resolved",
      "resolution" => { "disposition" => "verified", "evidence_ids" => [@id], "rationale" => "Checked." })
    assert_equal question["revision_digest"], answer["previous_revision_digest"]
    assert_raises(Rea::Error) { update(question) }
    saved = @session.call("get_evidence_bundle", {})
    path = write("saved.json", JSON.generate(saved))
    other = Rea::Session.new
    assert_equal({ "imported" => 3, "unknowns_added" => 2, "total" => 3 }, other.import(path))
    assert_equal 0, other.import(path)["unknowns_added"]
    assert_equal saved, other.call("get_evidence_bundle", {})
    assert_equal 2, other.call("inspect_evidence_bundle", path: path, detail: "summary")["unknown_revisions"]
    assert_equal [answer], other.call("list_unknowns", status: "resolved")["items"]
    assert other.call("verify_unknown_resolution", unknown_id: answer["unknown_id"])["truthVerified"]
    saved["unknowns"].first["question"] = "Altered"
    assert_raises(Rea::Error) { Rea::Evidence.records(saved) }
  end

  test "new questions inherit the selected file digest and keep their identity after closing it" do
    args = { domain: "demo", severity: "medium", question: "How was this measured?" }
    unscoped = @session.call("record_unknown", args)
    selected = @session.call("open_binary", path: @path).fetch("result")
    scoped = @session.call("record_unknown", args)
    refute_equal unscoped["unknown_id"], scoped["unknown_id"]
    assert_equal selected["sha256"], scoped["scope_digest"]
    @session.call("close_binary", {})
    assert_equal selected["sha256"], update(scoped, "status" => "investigating")["scope_digest"]
    rows = Rea::Evidence.records(@session.call("get_evidence_bundle", {}))
    mutation = rows.find { |row| row["evidence_id"] == scoped["mutation_evidence_ids"].first }
    assert_equal selected["sha256"], mutation.dig("subject", "identity", "sha256")
  end

  test "unproven resolutions, missing evidence and cyclic dependencies leave the session unchanged" do
    first = @session.call("record_unknown", domain: "demo", severity: "high", question: "One?")
    second = @session.call("record_unknown", domain: "demo", severity: "high", question: "Two?",
      relationships: [{ "type" => "depends-on", "unknown_id" => first["unknown_id"] }])
    before = JSON.generate(@session.call("get_evidence_bundle", {}))
    assert_raises(Rea::Error) { update(first, "supporting_evidence_ids" => ["ev_#{"d" * 64}"]) }
    assert_raises(Rea::Error) do
      update(first, "status" => "resolved", "resolution" => { "disposition" => "verified", "evidence_ids" => [@id], "rationale" => "No support" })
    end
    assert_raises(Rea::Error) { update(first, "relationships" => [{ "type" => "depends-on", "unknown_id" => second["unknown_id"] }]) }
    assert_equal before, JSON.generate(@session.call("get_evidence_bundle", {}))
  end

  private

  def update(row, changes = {})
    args = row.slice(*Rea::Unknowns::UPDATE.keys.map(&:to_s)).merge(changes, "expected_revision" => row["revision"])
    @session.call("update_unknown", args)
  end
end
