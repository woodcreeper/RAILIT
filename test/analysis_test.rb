require_relative "test_helper"

class AnalysisTest < ActiveSupport::TestCase
  test "REA 7.1 directory digest and graph match on a nested application" do
    write("lib/test.js", "export const value = 42;\n")
    write("package.json", %Q({"name":"rea-example","main":"app.js"}\n))
    write("app.js", %Q(import {value} from "./lib/test.js"; console.log\(value\)\n))
    record = inspect_path(@dir)
    assert_equal "cf863511f7f13370eba2d8ad5532b2f4cd5512f595e2d81132b9a25cf0335b06", record.dig("subject", "identity", "sha256")
    inventory = Rea::Views.inventory(record)
    inventory["occurrences"].first["declared_size"] = 160
    graph = inventory.slice("nodes", "occurrences", "edges", "integrity_contradictions")
    assert_equal "54841079ad0df184e3f1405ef0f4cf376617735dfd380bbe74d9ecd748d76ea3", Rea::Evidence.digest(graph)
    assert_equal "lib/test.js", record.dig("normalized_result", "imports", 0, "to")
  end

  test "static TypeScript, dynamic imports, Electron, cycles and syntax errors" do
    write("main.ts", 'import "./lib"; ipcMain.handle("notes", () => 1); throw Error("never run")')
    write("lib.ts", 'export const x: number = 1; import("./main"); require("external")')
    write("bad.js", "const x = ;")
    record = inspect_path(@dir)
    trace = Rea::Views.trace(record, { "kind" => "module", "value" => "main.ts" }, "forward")
    assert_equal %w[main.ts lib.ts], trace.dig("normalized_result", "modules").pluck("path")
    assert_equal "notes", trace.dig("normalized_result", "calls", 0, "value")
    assert_match(/bad.js/, record["limitations"].join)
    assert_nil record.dig("normalized_result", "imports").find { |i| i["specifier"] == "external" }["to"]
  end

  test "flat archive members, deduplicated content and changed files" do
    left = inspect_path(write("a.zip", zip("a.js" => "1", "b.js" => "1", "gone" => "2")))
    right = inspect_path(write("b.zip", zip("a.js" => "1", "b.js" => "2", "new" => "3")))
    assert_equal 3, Rea::Views.inventory(left)["nodes"].size
    diff = Rea::Views.compare(left, right).fetch("normalized_result")
    assert_equal 1, diff["unchanged"]
    assert_equal %w[changed removed added], diff["rows"].pluck("status")
  end

  test "refuses traversal, malformed archives and symlinks" do
    assert_raises(Rea::Error) { inspect_path(write("a.zip", zip("../outside" => "x"))) }
    assert_raises(Rea::Error) { inspect_path(write("bad.zip", "PK\x03\x04bad")) }
    File.symlink("a.zip", File.join(@dir, "alias"))
    assert_raises(Rea::Error) { inspect_path(@dir) }
    assert_raises(Rea::Error) { inspect_path(File.join(@dir, "alias")) }
  end

  test "tar data is read in memory" do
    require "rubygems/package"
    io = StringIO.new("".b)
    Gem::Package::TarWriter.new(io) do |tar|
      tar.mkdir("lib", 0o755)
      tar.add_file_simple("lib/file", 0o644, 2) { |file| file.write("hi") }
    end
    record = inspect_path(write("bundle.tar", io.string))
    assert_equal ["lib/file"], Rea::Views.index(record).keys
    refute File.exist?(File.join(@dir, "lib"))
  end

  test "ASAR extents and integrity" do
    source = "export const a = 3;"
    header = JSON.generate(files: { "app.js" => { offset: "0", size: source.size,
      integrity: { algorithm: "SHA256", hash: Digest::SHA256.hexdigest(source) } } })
    payload = header.ljust((header.size + 3) / 4 * 4, "\0")
    image = [4, payload.size + 8, payload.size + 4, header.size].pack("V*") + payload + source
    assert_equal ["a"], inspect_path(write("a.asar", image)).dig("normalized_result", "modules", 0, "exports")
    assert_raises(Rea::Error) { inspect_path(write("b.asar", image.chop + "x")) }
    assert_raises(Rea::Error) { inspect_path(write("b.asar", image.chop)) }
  end

  test "ELF, PE, Mach-O and unknown bytes" do
    elf = "\x7fELF\x02\x01".b.ljust(64, "\0")
    elf[18, 2] = [62].pack("v")
    pe = "MZ".b.ljust(60, "\0") + [64].pack("V") + "PE\0\0" + [34404].pack("v") + "\0" * 18
    mach = [0xfeedfacf, 0x100000c, 0, 2, 0, 0, 0, 0].pack("V*")
    assert_equal "x86_64", Rea::Native.header(elf)["architecture"]
    assert_equal "pe", Rea::Native.header(pe)["format"]
    assert_equal "arm64", Rea::Native.header(mach)["architecture"]
    assert_nil Rea::Native.header("unknown")
    assert_equal 0, inspect_path(write("empty", "")).dig("normalized_result", "entropy", "file_entropy")
  end

  test "SQLite ordinary tables, selected columns, binary blobs and rejected views" do
    require "sqlite3"
    db = SQLite3::Database.new(":memory:")
    db.execute_batch("CREATE TABLE notes(id integer, content blob); INSERT INTO notes VALUES (1, x'ccff'),(2, x'aa'); CREATE VIEW v AS SELECT * FROM notes;")
    data = db.serialize
    db.close
    path = write("sample.db", data)
    result = inspect_path(path, operation: "inspect_sqlite_database", table: "notes", columns: ["content"], row_limit: 1)
    assert_equal [[{ "hex" => "ccff" }]], result.dig("normalized_result", "rows", "values")
    assert_equal data, File.binread(path)
    assert_raises(Rea::Error) { Rea::Database.inspect_bytes(data, table: "v") }
    assert_raises(Rea::Error) { Rea::Database.inspect_bytes(data, table: "notes", columns: ["missing"]) }
  end
end
