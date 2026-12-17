require "test_helper"

class RustTest < ActiveSupport::TestCase
  def leb(n) = n < 128 ? n.chr : ((n & 127) | 128).chr + leb(n >> 7)

  def wasm(packages, suffix = "")
    payload = "\x07.dep-v0".b + Zlib::Deflate.deflate(JSON.generate("packages" => packages)) + suffix
    "\0asm\x01\0\0\0\0".b + leb(payload.size) + payload
  end

  def inspect_bytes(data, **options)
    record = Rea::Session.new(absolute: true).call("inspect_rust_binary", options.merge(path: write("demo.wasm", data)))
    Rea::Evidence.verify!(record).fetch("normalized_result")
  end

  def package(name, deps = [])
    { "name" => name, "version" => "1.0.0", "source" => "crates.io", "dependencies" => deps }
  end

  test "dependency edges use package order and only members of cycles are marked" do
    rows = [package("a", [1]), package("b", [0]), package("c", [0]), package("d", [3]).merge("root" => true)]
    result = inspect_bytes(wasm(rows))
    assert_equal "wasm", result["architecture"]
    metadata = result["auditable_metadata"]
    assert_equal 3, metadata["root_package_index"]
    assert_equal [0, 1, 3], metadata["cyclic_dependency_indices"]
    assert_equal ["a", "b", "c", "d"], metadata["packages"].pluck("name")
    assert_equal({ "from_index" => 2, "to_index" => 0 }, metadata["dependency_edges"][2])
    refute metadata["packages"][0]["root"]
    assert_nil metadata["packages"][1]["features"]
  end

  test "bounds compressed bytes, inflated JSON and graph references" do
    image = wasm([package("demo")])
    assert_raises(Rea::Error) { inspect_bytes(image, max_compressed_dependency_bytes: 1) }
    assert_raises(Rea::Error) { inspect_bytes(image, max_inflated_dependency_bytes: 1) }
    assert_raises(Rea::Error) { inspect_bytes(image.chop) }
    assert_raises(Rea::Error) { inspect_bytes(wasm([package("demo", [1])])) }
    assert_raises(Rea::Error) { inspect_bytes(wasm([package("demo")], "trailing")) }
    assert_raises(Rea::Error) { inspect_bytes(image, producer_limits: { "output_bytes" => 1 }) }
  end

  test "compiler paths are inferences and absent metadata is unknown" do
    data = "/rustc/#{"a" * 40}/"
    image = "\0asm\x01\0\0\0\x0b".b + leb(data.size) + data
    result = inspect_bytes(image)
    assert_nil result["auditable_metadata"]
    assert_equal "inferred", result.dig("rustc_commit", "evidence_kind")
    assert_equal "a" * 40, result.dig("rustc_commit", "hashes", 0, "hash")
    assert_equal 10, result.dig("rustc_commit", "hashes", 0, "file_offset")
  end
end
