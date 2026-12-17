require "test_helper"

class JavascriptEvidenceTest < ActiveSupport::TestCase
  setup do
    @session = Rea::Session.new(absolute: true)
    @before = analyze("before", 'export function note(){return {label:"Notes",count:1,meta:{public:false}}}')
    @after = analyze("after", 'export const note = () => ({label:"Journal",items:2,meta:{public:false}})')
  end

  def analyze(directory, source)
    path = write("#{directory}/app.js", source)
    @session.call("analyze_javascript_application", input_path: File.dirname(path))
  end

  def compare(left, right)
    selection = { left_module_path: "app.js", left_export_name: "note", right_module_path: "app.js", right_export_name: "note" }
    record = @session.call("compare_javascript_export_shapes", selection.merge(left: left, right: right))
    Rea::Evidence.verify!(record)["normalized_result"]
  end

  def trace(record, kind, value, direction, **options)
    seed = { "kind" => kind, kind == "property" ? "name" : "value" => value }
    query = { "seed" => seed, "direction" => direction }.merge(options.stringify_keys)
    result = @session.call("trace_javascript_semantics", application: record, query: query)
    Rea::Evidence.verify!(result)["normalized_result"]
  end

  test "compares named exports from saved records after source removal" do
    path = File.join(@dir, "saved.json")
    @session.call("export_evidence_bundle", path: path)
    File.unlink(File.join(@dir, "before", "app.js"))
    result = compare({ "kind" => "evidence-file", "path" => path, "evidence_id" => @before["evidence_id"] },
      { "kind" => "retained-evidence", "evidence_id" => @after["evidence_id"] })
    assert_equal({ "added" => 1, "removed" => 1, "changed" => 1, "unknown" => 0 }, result["summary"])
    assert_equal %w[/count /items /label], result["changes"].pluck("path")
    assert_equal "Journal", result.dig("changes", 2, "right", "value")
    assert_equal [@before["evidence_id"], @after["evidence_id"]], result["evidence_links"]
    assert_raises(Rea::Error) { compare(@before, @before) }
    assert_raises(Rea::Error) { compare(@before, @after.merge("parameters" => { "edited" => true })) }
  end

  test "computed keys and spread do not imply absence" do
    partial = analyze("dynamic", 'export function note(n) { return { ...n, [n.id]: 1, "a/b~": n.title } }')
    result = compare(@before, partial)
    assert_equal "partial", result.dig("coverage", "status")
    assert_equal 4, result.dig("summary", "unknown")
    assert_includes result["changes"].pluck("path"), "/a~1b~0"
    assert_equal 0, result.dig("summary", "removed")
  end

  test "traverses declared object fields and fetch literals in both directions" do
    result = trace(@before, "literal", false, "forward-influence")
    assert_equal %w[literal property-slot return-site], result["nodes"].pluck("kind").sort
    assert_equal 2, result.dig("summary", "traversed_relations")
    assert_equal "partial", result["status"]
    result = trace(@before, "property", "label", "backward-provenance")
    assert_equal %w[literal property-slot], result["nodes"].pluck("kind").sort
    app = analyze("offline", 'const items = fetch("/notes")')
    assert_equal 1, trace(app, "endpoint", "/notes", "backward-provenance").dig("summary", "traversed_relations")
    assert_empty trace(app, "endpoint", "/notes", "backward-provenance", allowed_relations: ["calls"])["relations"]
    assert_raises(Rea::Error) { trace(app, "literal", 3, "sideways") }
  end

  test "recorded graph traversal follows a cycle once and excludes candidate edges by default" do
    nodes = %w[a b c].map { |id| { "node_id" => id, "kind" => "literal", "properties" => { "value" => id } } }
    edges = [%w[a b resolved], %w[b a resolved], %w[b c candidate]].map do |from, to, resolution|
      { "source_node_id" => from, "target_node_id" => to, "relation" => "calls", "relation_id" => from + to, "resolution" => resolution }
    end
    graph = { "graph_id" => "sample", "nodes" => nodes, "relations" => edges }
    record = Rea::Evidence.create(@after["subject"], @after["operation"], { "semantic_graph" => graph })
    assert_equal 2, trace(record, "literal", "a", "forward-influence")["nodes"].size
    assert_equal 3, trace(record, "literal", "a", "forward-influence", include_ambiguous_dynamic_edges: true)["nodes"].size
    assert_equal 2, trace(record, "literal", "b", "callers")["relations"].size
  end
end
