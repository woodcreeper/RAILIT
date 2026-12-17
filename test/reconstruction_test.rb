require "test_helper"
require_relative "../lib/rea/reconstruction"

class ReconstructionTest < ActiveSupport::TestCase
  setup do
    @doc = fixture
    @result = @doc["verifier_results"].first
    @claim = @doc["claims"].first
    @boundary = @doc["boundaries"].first
    @owner = @doc["owners"].first
    @proof = @doc["package_proofs"].first
  end

  test "only qualified current proof returns ready, with upstream result identity" do
    report = evaluate
    assert_equal "ready", report["status"]
    assert_equal "6cc1cfcd64e05cde21e23d7e926907283cb530e77a1adf6ed027bad18fa73d78", Rea::Evidence.digest(report)
    @doc["owners"] << @owner.dup
    assert_equal "partial", evaluate["status"]
    assert_equal "b744a3ab81064dfaf63890f09d27ac00896672a395731d4e14b991ca270d2abb", Rea::Evidence.digest(evaluate)
  end

  test "missing inventory and proof yield sorted actionable reasons" do
    @doc.each { |key, value| value.clear if key != "boundaries" && value.is_a?(Array) }
    @doc["evidence_bundle"] = Rea::Evidence.bundle([])
    report = evaluate
    assert_equal "partial", report["status"]
    assert_equal %w[claim-missing package-proof-missing surface-missing], report["reasons"].pluck("code")
    assert_equal 3, report["recommended_probes"].size
    assert_equal "31b2d4d2fb774b1b95e61730913dbab43eaa5fc69f98eb1f7e5ee808c937f681", Rea::Evidence.digest(report)
  end

  test "claim dependencies include cycles once and report missing transitive surfaces" do
    page = @doc["surfaces"].first
    page["dependency_surface_ids"] = ["image"]
    image = page.merge("surface_id" => "image", "dependency_surface_ids" => ["page"])
    @doc["surfaces"] << image
    @doc["owners"] << @owner.merge("surface_id" => "image")
    assert_equal "ready", evaluate["status"]
    assert_equal 2, evaluate.dig("summary", "required_surfaces")
    image["dependency_surface_ids"] << "credits"
    assert_equal "partial", evaluate["status"]
    assert_equal "image", evaluate.dig("reasons", 0, "subject_id")
    assert_equal "dependency-surface-missing", evaluate.dig("reasons", 0, "code")
  end

  test "equal instants with conflicting results cannot hide failures and precision breaks ties" do
    @result["observed_at"] = (Time.now - 30).utc.strftime("%FT%T.00000000001Z")
    other = @result.merge("status" => "fail", "observed_at" => @result["observed_at"].sub("Z", "0+00:00"))
    @doc["verifier_results"] << other
    assert_equal "verifier-result-ambiguous", evaluate.dig("reasons", 0, "code")
    @doc["verifier_results"].reverse!
    assert_equal "unknown", evaluate["status"]
    other["observed_at"] = @result["observed_at"].sub("1Z", "2Z")
    assert_equal "failed", evaluate["status"]
    other["observed_at"] = (Time.now + 3600).utc.iso8601
    assert_equal "verifier-result-stale", evaluate.dig("reasons", 0, "code")
  end

  test "weak, stale, incomplete or incompatible observations never qualify" do
    note = @doc.dig("evidence_bundle", "records").find { |r| r["authority"] == "analyst-inference" }
    changes = { "observed_at" => "2001-01-01T01:00Z", "repeats" => 1, "evidence_ids" => [note["evidence_id"]],
      "covered_dimensions" => ["layout"], "artifact_sha256s" => ["5" * 64], "owner_sha256s" => [],
      "contract_sha256" => "9" * 64, "normalization_sha256" => "9" * 64, "status" => "truncated" }
    changes.each do |field, value|
      @doc["verifier_results"] = [@result.merge(field => value)]
      assert_equal "unknown", evaluate["status"], field
    end
    @doc["verifier_results"] = [@result]
    @proof["evidence_ids"] = [note["evidence_id"]]
    assert_equal "package-proof-unknown", evaluate.dig("reasons", 0, "code")
    @proof["status"] = "fail"
    assert_equal "unknown", evaluate["status"]
  end

  test "explicit failures and active scoped contradictions override lesser issues" do
    @owner["ownership"].merge!("authority_route" => "detected", "package_state" => "missing", "path_state" => "unknown")
    @proof["status"] = "fail"
    report = evaluate
    assert_equal "failed", report["status"]
    assert_equal "559730c4af51718a42d816685a84e973e03f5967a79fba1f84f790bb597a6798", Rea::Evidence.digest(report)
    @doc["contradictions"] << { "contradiction_id" => "different", "status" => "active",
      "claim_ids" => ["other"], "surface_ids" => [], "evidence_ids" => report["evidence_ids"] }
    refute_includes evaluate["reasons"].pluck("code"), "active-contradiction"
    @doc["contradictions"].first["claim_ids"] << @claim["claim_id"]
    assert_includes evaluate["reasons"].pluck("code"), "active-contradiction"
  end

  test "open questions must be admitted by the selected boundary" do
    revisions = []
    records = @doc.dig("evidence_bundle", "records").index_by { |r| r["evidence_id"] }
    question = Rea::Unknowns.call("record_unknown", { "severity" => "low", "domain" => "pages",
      "question" => "Which language is this page?" }, revisions, records)
    @doc["evidence_bundle"] = Rea::Evidence.bundle(records.values, revisions)
    @doc["residual_unknown_ids"] << question["unknown_id"]
    assert_equal "active-unknown", evaluate.dig("reasons", 0, "code")
    @boundary["allowed_unknown_ids"] << question["unknown_id"]
    assert_equal "ready", evaluate["status"]
  end

  test "invalid documents fail before any reassuring verdict" do
    [
      ->(doc) { doc["unrecognized"] = true },
      ->(doc) { doc["claims"].first["title"] = "\u00a0" },
      ->(doc) { doc["surfaces"].first["artifact_id"] = "release\n" },
      ->(doc) { doc["artifacts"].first["environment_sha256"] += "\n" },
      ->(doc) { doc["surfaces"] << doc["surfaces"].first },
      ->(doc) { doc["owners"].first["surface_id"] = "missing" },
      ->(doc) { doc["verifier_results"].first["observed_at"] = "2025-02-29T12:00Z" },
      ->(doc) { doc["verifier_results"].first["evidence_ids"] = ["ev_" + "9" * 64] },
      ->(doc) { doc["verifier_contracts"].first["minimum_repeats"] = 1 },
      ->(doc) { doc["verifier_contracts"].first["normalization_removes_dimensions"] = true },
      ->(doc) { doc.dig("evidence_bundle", "records").first["operation"] = "changed" },
      ->(doc) { doc["residual_unknown_ids"] = ["missing"] }
    ].each do |change|
      @doc = fixture
      change.call(@doc)
      assert_raises(Rea::Error) { evaluate }
    end
  end

  private

  def evaluate
    Rea::Reconstruction.call("evaluate_reconstruction_coverage", { "coverage" => @doc, "boundary_id" => "home" })
  end

  def fixture
    records = %w[shipped-artifact controlled-replay analyst-inference].map do |authority|
      Rea::Evidence.create(Rea::Unknowns::SUBJECT, "verification_fixture", { "source" => authority },
        authority: authority, confidence: "observed")
    end
    artifact, replay = records.map { |r| r["evidence_id"] }
    sha, owner, normalization = %w[1 2 3].map { |digit| digit * 64 }
    contract = { "verifier_id" => "verify.page", "claim_ids" => ["title"], "dimensions" => %w[layout text],
      "authority" => "controlled-replay", "max_age_ms" => 86_400_000, "minimum_repeats" => 2,
      "normalization_sha256" => normalization, "normalization_removes_dimensions" => false }
    contract["contract_sha256"] = Rea::Evidence.digest(contract)
    {
      "evidence_bundle" => Rea::Evidence.bundle(records),
      "artifacts" => [{ "artifact_id" => "release", "artifact_sha256" => sha, "version" => "1",
        "environment_sha256" => "4" * 64, "evidence_ids" => [artifact] }],
      "surfaces" => [{ "surface_id" => "page", "family" => "document", "artifact_id" => "release", "occurrence_id" => nil,
        "location" => "home", "authority" => "observed", "dependency_surface_ids" => [], "evidence_ids" => [artifact] }],
      "owners" => [{ "surface_id" => "page", "ownership" => { "disposition" => "implemented",
        "owner_path" => "page.html", "owner_export" => nil, "owner_sha256" => owner,
        "path_state" => "present", "package_state" => "distributed", "authority_route" => "none" } }],
      "claims" => [{ "claim_id" => "title", "title" => "Page header", "kind" => "visual", "surface_ids" => ["page"],
        "required_dimensions" => ["text"], "required_authority" => "controlled-replay" }],
      "verifier_contracts" => [contract],
      "verifier_results" => [{ "verifier_id" => "verify.page", "contract_sha256" => contract["contract_sha256"],
        "observed_at" => (Time.now - 120).utc.iso8601, "status" => "pass", "covered_claim_ids" => ["title"],
        "covered_dimensions" => ["text"], "artifact_sha256s" => [sha], "owner_sha256s" => [owner],
        "normalization_sha256" => normalization, "repeats" => 2, "evidence_ids" => [replay] }],
      "residual_unknown_ids" => [], "contradictions" => [],
      "package_proofs" => [{ "proof_id" => "build1", "kind" => "build", "status" => "pass",
        "artifact_sha256s" => [sha], "evidence_ids" => [replay] }],
      "boundaries" => [{ "boundary_id" => "home", "title" => "Landing page", "required_surface_ids" => ["page"],
        "required_claim_ids" => ["title"], "required_package_proof_kinds" => ["build"],
        "allowed_dispositions" => [], "allowed_unknown_ids" => [] }]
    }
  end
end
