# Using the Ruby tools

Run these from the RAILIT checkout after `bundle install`. The [coverage table](compatibility.md#check-coverage) compares the Ruby stdio server with REA 7.1.0. Use `script/parity --native --missing` for every missing name. No REA build or Node runtime is needed for the examples below.

## Start with a file

```sh
bin/rea inspect-file-strings examples/sightings.csv --detail summary --json
bin/rea inspect-byte-entropy examples/sightings.csv --block-size 256 --json > bytes.json
bin/rea inspect-analysis-view '{"source":{"kind":"evidence-file","path":"bytes.json"},"view":{"kind":"byte-entropy","collection":"blocks","limit":1}}' --json
```

The first command shows printable text and encoding counts. The second hashes the entire file and measures each block. The third reads the saved evidence. Continue with `coverage.next_offset` when present. A `file-strings` view pages the strings in a complete string record. Save a complete record before paging across separate CLI calls.

## Navigate a local document

```sh
bin/rea list-segments --target examples/sightings.csv --json
bin/rea read-bytes '{"address":"0x0","length":12}' --target examples/sightings.csv --json
```

A regular text file has a single flat region. For compiled files the reader maps ELF load segments, PE sections or the first Mach-O slice. It exposes ELF and Mach-O procedure candidates from available symbols. Stripped files can have no names. The previous and next addresses step by one mapped byte. There is no instruction decoder or running process behind the cursor.

## Keep an investigation open

Run `bin/rea setup` to print the MCP configuration. Connect a trusted local client to `bin/rea mcp`. Send the following tool calls over **one connection**, replacing the example absolute path with your copy.

| Tool | Arguments | Result |
| --- | --- | --- |
| `open_binary` | `{"path":"/absolute/path/to/examples/sightings.csv"}` | File identity and digest |
| `binary_session` | `{"detail":"complete"}` | Active target, evidence totals and tool prerequisites |
| `set_bookmark` | `{"address":"0x0","name":"CSV header"}` | Session bookmark |
| `set_comment` | `{"address":"0x0","comment":"Field names start here"}` | Private annotation |
| `inspect_address_context` | `{"address":"0x0"}` | Name, procedure, comments and bookmarks at this address |
| `list_bookmarks` | `{}` | Named bookmark at the first byte |
| `reset_investigation` | `{"save_path":"/absolute/path/to/new-checkpoint.json"}` | Writes a new bundle before clearing retained records and question history |
| `close_binary` | `{}` | Releases the document and its annotations |

The first navigation request creates a read-only snapshot and checks the selected digest. Later navigation reads that snapshot. Reopen the file to see changes. Importing an evidence bundle restores evidence and question history. Cursor and annotation state live only in the open document.

`inspect_analysis_settings` lists effective limits, origin and revision. `update_analysis_settings` accepts a batch such as `{"expected_revision":0,"changes":[{"setting":"artifact.member_count","action":"set","value":500}]}`. Invalid changes and stale revisions leave the batch unapplied. The four settings control archive member count, ASAR header size, regex deadline and automatic result summaries.

## Compare a JavaScript change

```sh
work=$(mktemp -d)
mkdir "$work/old" "$work/new"
printf '%s\n' 'export function note() { return {label:"Notes", count:1} }' > "$work/old/app.js"
printf '%s\n' 'export function note() { return {label:"Journal", items:1} }' > "$work/new/app.js"
bin/rea analyze-javascript-application "$work/old" --json > "$work/old.json"
bin/rea analyze-javascript-application "$work/new" --json > "$work/new.json"
(
  cd "$work" || exit
  printf '%s\n' '{"left":{"kind":"evidence-file","path":"old.json"},"right":{"kind":"evidence-file","path":"new.json"},"left_module_path":"app.js","right_module_path":"app.js","left_export_name":"note","right_export_name":"note"}' |
    "$OLDPWD/bin/rea" compare-javascript-export-shapes - --json
)
```

Expect one changed label, one removed count and one added items field. This projection supports a single explicit object return from a directly exported function or arrow. Spreads, computed keys and nonliteral values can yield unknowns. `trace_javascript_semantics` traverses recorded relations in imported graphs. Its Ruby projection covers explicit object returns and literal fetch calls. It always reports partial coverage.

## Trace a saved web script

If you already have a saved REA page inspection or browser scenario with script bytes, run `bin/rea export-web-scripts capture.json new-export --json`. Choose an unused directory name under an existing parent. The exporter checks recorded byte counts and SHA-256 hashes. It writes `manifest.json` and puts available sources in `files/`. Missing bodies remain listed as unavailable. It checks fields used by the export and leaves unrelated browser metadata unchecked. The file limit is 64 MiB per capture and 16 MiB per script.

Try the [two-script example](../examples/script-export). Start in the repository root.

```sh
bin/rea trace-web-module-imports '{"manifest_path":"examples/script-export/manifest.json","script_index":0}' --json
bin/rea trace-web-source-location '{"manifest_path":"examples/script-export/manifest.json","script_index":0,"source_map":{"path":"examples/script-export/files/modules/main.js.map","url":"https://example.test/modules/main.js.map"},"generated_position":{"line":2,"column":13}}' --json
```

The first command follows the import of `count` and reports script 1 as a captured candidate. The second finds the `label` declaration at line 2, column 13 of `src/main.ts`. Try column 12 to see the previous mapping. Lines start at 1 and columns count UTF-16 units from 0. Edit a copy of `main.js` and rerun either query. The check against the manifest will fail until the script and its recorded digest agree.

Both commands read the selected local script under `files/`. Neither contacts a browser or fetches URLs. The import reader uses Oxc and Ruby URI for HTTP(S) imports, re-exports, literal dynamic imports and unscoped import maps. Computed specifiers remain unknown. The source reader decodes version 3 regular maps and inline indexed sections, with an 8 MiB map limit. External sections, codec worker options and specialized source-text views are unavailable. URL normalization, runtime metadata and evidence IDs may differ from REA.

## Compare a collection of builds

Use `inspect_artifact` with `detail` set to `complete` on each build. Pass the returned evidence IDs to `cluster_artifacts` on the same connection.

```json
{
  "members": [
    {"label": "release", "evidence": {"kind": "retained-evidence", "evidence_id": "RELEASE_ID"}},
    {"label": "candidate", "evidence": {"kind": "retained-evidence", "evidence_id": "CANDIDATE_ID"}}
  ],
  "detail": "complete"
}
```

`families` groups byte-identical root files. Directories can have shared content without being byte-identical files. Check `shared_members` for matching content across the group and `partially_shared_members` for a subset. When inventory scopes disagree, read `unplaced_members` before drawing conclusions. Only the family list is paged.

Run `compare_artifacts` for a pair, then pass its retained reference in the `comparisons` array of `find_changed_behavior`. The report marks static changes as candidates. It requires the source inventories and leaves runtime behavior unknown.

## Verify one reconstruction claim

On a single MCP connection, inspect two separate files with `inspect_artifact`, then call `compare_artifacts` with the two retained references as `left` and `right`. Use the resulting comparison ID in this `verify_reconstruction` request.

```json
{
  "specification": {
    "name": "Release check",
    "claims": [{
      "claim_id": "sources",
      "title": "The two file inventories match",
      "kind": "structural-artifact",
      "dimension": "overall",
      "comparison_evidence_id": "COMPARISON_ID"
    }]
  }
}
```

Try two independent copies of a text file, then change a line in the second copy and inspect it again. The first claim should pass and the second should fail. Using the same observation twice yields `unknown` and records an open question. Ruby currently supports overall structural claims only. The verdict covers the declared comparison. It says nothing about visual or behavioral equivalence.

`evaluate_reconstruction_coverage` takes a named `boundary_id` and a self-contained REA coverage document with its evidence bundle. It checks ownership, claim requirements, recorded verifier results and package proofs. Missing inventory, stale results and failures produce distinct reasons. It never launches a verifier or checks out a project.

`build_reconstruction_obligation_ledger` links reviewed obligations to their owners, tests, dependencies and contradictory evidence. The [worked example](../test/ledger_test.rb) shows a complete request and how a failed verification affects the result. Ruby checks the supplied records. It cannot establish that a reported test actually ran. Automatic obligation generation from application graphs and qualification of process captures are outside this implementation.

## Choose a reader

| Input | Native entry points and scope |
| --- | --- |
| Package or contract | `inspect-cargo-manifest`, `inspect-deb-package`, `inspect-oci-image-layout`, `inspect-erlang-beam`, `inspect-api-contract` for OpenAPI JSON or YAML, `inspect-model-artifact` for safetensors |
| Apple resources | `open_bundle_resources` binds an app for plist, keyed archive, keyed NIB and asset queries. `inspect-apple-ips` reads a crash report without joining executables. Keyed object tables remain data. |
| Apple applications | Pass an array of inspection references in `inventory_evidence` to `project_apple_application_graph`. It groups bundle paths and component hashes from complete inventories. Runtime hints are inferences. Native inventory treats IPA bytes as ZIP, so shallow iOS roots under `Payload/` need an imported IPA inventory. |
| Compiled files | `inspect-macho`, `list-architectures`, `inspect-macho-function-starts`, `inspect-pe-overlay`, `inspect-pe-certificates`, `inspect-elf-notes` and `inspect-elf-debug-link`. Certificate metadata excludes trust verification. ELF core files and compressed notes are excluded. Only a caller-supplied debug candidate is opened. |
| Build metadata | `inspect-go-binary` reads inline Go 1.18+ build records. `inspect-rust-binary` reads cargo-auditable dependency sections and compiler path hints. Both use a 128 MiB input cap. |
| Compiled metadata | `inspect-baml` reads WPF markup records and leaves unknown serializers opaque. `inspect-v8-code-cache` reads cache headers and printable strings without loading V8. `inspect-kernel-module` reads uncompressed ELF relocatable module metadata and version declarations. |
| Python and LabVIEW | `inspect-python-pyc FILE` reads supported CPython 3.7–3.15 cache headers, names and code object metadata without invoking Python. Bytecode stays opaque. `inspect-labview-artifact FILE` reads standalone RSRC containers and the largest embedded PE resource. It reports section metadata and leaves diagram and program data undecoded. |
| Desktop and system files | `inspect-desktop-application` classifies runtime markers without launching the app. `inspect-electron-fuses` reads stored settings. `inspect-windows-shortcut` leaves targets unresolved. `inspect-kernel-build-config` and `inspect-devicetree` read embedded declarations. |
| WebAssembly | `inspect-wasm-artifact` reads Core WASM section boundaries, imports and exports. `compare-wasm-interfaces` compares declared signatures. Instruction validation, text decompilation and execution are excluded. |
| Saved web observations | `inspect-web-network-capture FILE har` reads HAR 1.2 metadata without URLs, headers or payloads. `inspect-playwright-trace` reads v10 ZIP metadata. `compare-web-screenshots` computes metrics for two supplied 8-bit RGB or RGBA PNGs. |
| Guidance | `bin/rea search-guidance '{"query":"plist","limit":2}' --json` searches the [local subset](../lib/rea/guidance/README.md). Use a returned locator with `read_guidance_section`. The upstream text mentions capabilities outside the Ruby subset. |

Use `bin/rea COMMAND --help` for the CLI syntax and `bin/rea capabilities --json` for the installed operations. MCP uses underscores in tool names and absolute file paths. CLI commands use hyphens. Dedicated readers are available through the CLI and MCP. Browser uploads continue to use the smaller Rails analysis flow.

## Host requirements

Ruby handles dispatch and analysis. Some formats use installed libraries, including Oxc, SQLite, liblzma and OpenSSL. The macOS-only readers for signing, compiled assets and Swift names need `codesign`, `assetutil` and `swift-demangle` respectively. The three optional client probes request versions from local adb, Apktool, or TShark and capinfos. They require trusted executables on an absolute PATH entry or explicitly configured executable paths. They never select devices or collect packets.

Record exports can contain local paths, strings, identifiers and metadata. Review them before sharing. The stdio server is intended for one trusted client with access to the user's local files.
