require "test_helper"
require_relative "../lib/rea/ledger"

class LedgerTest < ActiveSupport::TestCase
  setup do
    @input = request
    @review = @input["reviewed_obligations"].first
    @binding = @input.dig("manifest", "bindings", 0)
  end

  test "empty input cannot claim closure" do
    doc = { "evidence_bundle" => Rea::Evidence.bundle([]), "reviewed_obligations" => [],
      "manifest" => { "bindings" => [], "contradictions" => [] } }
    ledger = evaluate(doc, "ev_d1436dba9bf95a1ca2e1169bcd22e0bfac97736b19c62f5fa881b732437fecbe")
    assert_equal "unknown", ledger["status"]
    assert_equal "partial", ledger.dig("coverage", "status")
  end

  test "reviewed observations and qualified cases reproduce the upstream closure and Evidence ID" do
    ledger = evaluate(@input, "ev_88242cfcea1b17d6dfa525ae04e26a3a141c6844763a7d4cd05538591df44b31")
    assert_equal "ready", ledger["status"]
    assert_equal "verified", ledger.dig("obligations", 0, "status")
    assert_equal 1, ledger.dig("summary", "verified")
    assert_equal "view.rb", ledger.dig("ownership_graph", 0, "module_path")
    assert_equal 2, ledger["evidence_links"].size
    semantic = ledger.except("closure_digest", "ledger_id").merge("schema" => "ReconstructionObligationClosure")
    assert_equal Rea::Evidence.digest(semantic), ledger["closure_digest"]
  end

  test "a declared pass cannot override observed failures or a contradiction" do
    ledger = evaluate(request(false), "ev_36eb3249f9a4f28168673c7277a5a4a20aa261101e5ad251ca5d7699efee20bc")
    assert_equal "failed", ledger["status"]
    assert_equal %w[fixture-failed verifier-failed], codes(ledger)
    @input["manifest"]["contradictions"] << { "obligation_id" => "home", "evidence_ids" => ledger["evidence_links"] }
    assert_equal "unknown", evaluate["status"]
    @input["manifest"]["contradictions"] << { "obligation_id" => "home", "evidence_ids" => @input.dig("evidence_bundle", "records").pluck("evidence_id") }
    assert_equal "failed", evaluate["status"]
    assert_equal ["home"], evaluate.dig("reports", "contradicted_obligation_ids")
  end

  test "diagnostics distinguish bad owner, wrong revision, skipped verifier and unqualified evidence" do
    @binding["owner"]["owner_sha256"] = "2" * 64
    ledger = evaluate
    assert_equal "open", ledger["status"]
    assert_equal %w[inapplicable-fixture-proof inapplicable-verifier-proof], codes(ledger)
    @binding["owner"]["owner_sha256"] = "1" * 64
    @review["obligation_version"] = 3
    evaluate(@input, "ev_d011cc41277d374d152b429648ad6041233d595d267c31c93feae777df2eade7")
    @review["obligation_version"] = 1
    @binding["verifier"].merge!("status" => "skipped", "enumerated_obligation_ids" => ["other"])
    @review["required_original_authority"] = "runtime"
    @review["required_fixture_authority"] = "renderer"
    assert_equal %w[static-only verifier-does-not-enumerate verifier-unavailable weak-fixture-authority weak-original-case-authority], codes(evaluate)
  end

  test "dependencies propagate through cycles and remain order independent" do
    @review["dependency_obligation_ids"] = ["credits"]
    @input["reviewed_obligations"] << @review.merge("obligation_id" => "footer", "dependency_obligation_ids" => ["home"])
    ledger = evaluate(@input, "ev_ca077f595730d56207d29eb4b95741aac1bc98f68e783fd3733e105b974ac6b5")
    assert_equal ["blocked", "blocked"], ledger["obligations"].pluck("status")
    @input["reviewed_obligations"].reverse!
    assert_equal ledger, evaluate
    @review["dependency_obligation_ids"] = ["footer"]
    assert_equal ["blocked", "blocked"], evaluate["obligations"].pluck("status")
  end

  test "missing proofs prevent closure and ambiguous owners have no binding" do
    @binding["verifier"]["result_evidence_id"] = "ev_" + "9" * 64
    ledger = evaluate(@input, "ev_0161d09da9a503800619037a9c2a59f9af868a8ddcb1321e408eb06b23ea8620")
    assert_equal "unknown", ledger["status"]
    assert_includes codes(ledger), "missing-verifier-result"
    @input["manifest"]["bindings"] << @binding.dup
    assert_includes codes(evaluate), "ambiguous-owner"
    assert_empty evaluate["ownership_graph"]
  end

  test "unsafe assumptions about unprocessed application graphs prevent a ready result" do
    graph = Rea::Evidence.create(Rea::Unknowns::SUBJECT, "analyze_javascript_application", {})
    @input["evidence_bundle"] = Rea::Evidence.bundle(@input.dig("evidence_bundle", "records") + [graph])
    ledger = evaluate
    assert_equal "unknown", ledger["status"]
    assert_equal "partial", ledger.dig("coverage", "status")
    assert_includes ledger["limitations"].first, graph["evidence_id"]
  end

  test "unknown review Evidence, malformed inputs and altered proof records are refused" do
    assert_raises(Rea::Error) { evaluate(@input.merge("extra" => true)) }
    @review["review_evidence_ids"] << "ev_" + "0" * 64
    assert_raises(Rea::Error) { evaluate }
    @review["review_evidence_ids"].pop
    @input.dig("evidence_bundle", "records").first["operation"] = "altered"
    assert_raises(Rea::Error) { evaluate }
  end

  private

  def codes(ledger)
    ledger.dig("obligations", 0, "diagnostics").pluck("code")
  end

  def evaluate(input = @input, expected = nil)
    record = Rea::Ledger.call("build_reconstruction_obligation_ledger", input)
    assert_equal expected, record["evidence_id"] if expected
    Rea::Evidence.verify!(record)["normalized_result"]
  end

  def request(passed = true)
    original = Rea::Evidence.create(Rea::Unknowns::SUBJECT, "original", { "label" => "Notes" }, confidence: "observed")
    fixture = { "case_kind" => "positive", "fixture_id" => "label" }
    verifier = { "verifier_id" => "check", "claim_id" => "title" }
    proof = { "obligation_id" => "home", "obligation_version" => 1, "owner_sha256" => "1" * 64,
      "fixtures" => [fixture.merge("passed" => passed)], "verifiers" => [verifier.merge("passed" => passed)] }
    result = Rea::Evidence.create(Rea::Unknowns::SUBJECT, "verify_reconstruction_obligations", { "bindings" => [proof] },
      predicate_type: "rea.reconstruction-proof", confidence: "observed", authority: "controlled-replay")
    review = { "obligation_id" => "home", "obligation_version" => 1, "title" => "Home", "application_layer" => "application",
      "family" => "view", "required" => true, "required_case_kinds" => ["positive"], "required_original_authority" => "static",
      "required_fixture_authority" => "integration", "required_verifier_authority" => "integration", "requires_parser_type" => false,
      "dependency_obligation_ids" => [], "residual_unknown_ids" => [], "unavailable_authority" => [], "required_next_evidence" => [],
      "target" => { "application_node_id" => nil, "semantic_node_id" => nil, "artifact_sha256" => nil, "location" => "page" },
      "disposition" => "active", "review_evidence_ids" => [original["evidence_id"]] }
    binding = { "obligation_id" => "home", "owner" => { "module_path" => "view.rb", "symbol" => "render", "owner_sha256" => "1" * 64 },
      "parser_type" => nil, "original_cases" => [{ "kind" => "positive", "evidence_id" => original["evidence_id"], "location" => "line one" }],
      "fixtures" => [fixture.merge("authority" => "integration", "evidence_ids" => [result["evidence_id"]])],
      "verifier" => verifier.merge("command" => "verify title", "authority" => "integration", "status" => "pass",
        "result_evidence_id" => result["evidence_id"], "enumerated_obligation_ids" => ["home"],
        "nondeterminism" => { "mode" => "total-order", "specification" => "one label" }) }
    { "evidence_bundle" => Rea::Evidence.bundle([original, result]), "reviewed_obligations" => [review],
      "manifest" => { "bindings" => [binding], "contradictions" => [] } }
  end
end
