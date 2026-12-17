# RAILIT.

**LOVE IT? WANT IT? DREAM IT? RAILIT.**

Flip It and Reverse It.

Describe a feature, drop in a file, or do both. RAILIT inspects the input locally and builds a working starter for supported behaviors. Try it in the browser, save the standalone HTML, or download an editable Rails project.

[How to RAIL anything](docs/how-to.md) · [Using the Ruby tools](docs/native.md) · [MCP tool index](docs/tools.md) · [How REA works](docs/rea.md) · [Builder specification](docs/builder.md) · [Compatibility and setup](docs/compatibility.md)

## Start

With Ruby 3.4.10 and Bundler installed, run the following commands from the checkout.

```sh
bundle install
bin/rea doctor
bin/rails server -b 127.0.0.1
```

Open the [builder](http://127.0.0.1:3000). Try this brief.

> Make a searchable collection called "My library" with fields for title, author and rating.

Add a book, search by author, and export CSV. For a file-first build, try [sightings.csv](examples/sightings.csv). The generated form starts empty. Its labels come from the header. The [interactive guide](http://127.0.0.1:3000/how-to) has downloadable examples and exercises with expected results.

The builder supports a notes editor, checklist, counter, countdown and searchable collections. It can also generate the guide’s interactive experiments. A feature outside these patterns requires additional implementation. A native binary yields static observations such as architecture and headers. It cannot be turned into the original source by this builder.

Open the [inspector](http://127.0.0.1:3000/inspect) for a sample analysis of [Orbit Notes](examples/orbit-notes). Select a module to filter the table. **New analysis** accepts one file or archive. **Compare** takes a second file. Use the CLI for directories.

### Local operation

One Ruby library serves the Rails app, CLI and Model Context Protocol server. The CLI and MCP server skip Rails boot. No frontend build step, database, external AI service or background worker is required. On compatible Macs the planner can use Apple’s on-device model for ambiguous text briefs. Set `RAILIT_MODEL=off` to use only deterministic rules.

Keep the server on loopback with a single process. Session-scoped previews and reports live in memory for up to an hour and may be evicted earlier. Export JSON to keep evidence. Review filenames, paths, source literals, database contents and prompts before sharing exports. The preview is temporary. Downloaded starters use browser storage.

### REA compatibility

This repository contains a **partial native Ruby port** of [REA 7.1.0](https://github.com/morluto/rea/tree/9dbeed6bccef36703e9bfb9838f77d4bfb13997d). See the [current coverage table](docs/compatibility.md#check-coverage) and run `script/parity --native --missing` to compare the Ruby server with the pinned tool list. Shared names include partial implementations. The [native guide](docs/native.md) explains the supported inputs and host requirements.

The optional `bin/rea --compat` process requires a separately linked REA checkout, Node and the original provider prerequisites. There is no automatic fallback. Check the two engines with `script/parity`, `script/compare-fixtures` and `script/compare-mcp`.

## Terminal

```sh
bin/rea --help
bin/rea analyze examples/orbit-notes --json > app.json
bin/rea inspect-analysis-view '{"source":{"kind":"evidence-file","path":"app.json"},"view":{"kind":"page","collection":"modules","limit":2}}'
bin/rea trace-application-feature '{"application":{"kind":"evidence-file","path":"app.json"},"seed":{"kind":"module","value":"app.js"},"direction":"forward"}'
bin/rea inspect-byte-entropy examples/orbit-notes/app.js --block-size 256 --timings
```

For a quick local comparison, run the following command.

```sh
bin/rea compare-artifacts '{"left":{"kind":"path","path":"examples/notes-electron"},"right":{"kind":"path","path":"examples/notes-web"}}' --json
```

For a repeatable comparison, save both records outside the input trees. The comparison reads the saved evidence and leaves the original builds alone.

```sh
bin/rea inspect-artifact old.zip --json > old.json
bin/rea inspect-artifact new.zip --json > new.json
bin/rea compare-artifacts '{"left":{"kind":"evidence-file","path":"old.json"},"right":{"kind":"evidence-file","path":"new.json"}}'
```

For JavaScript, use `analyze-javascript-application` to create the two records, then pass the same request shape to `compare-application-versions` to compare import and export names by module path. Use `compare` with two bundle paths to compare evidence IDs. Commands that take a JSON request also accept a request filename or `-` for stdin.

### Evidence

```sh
bin/rea analyze-javascript-application examples/orbit-notes --detail summary --evidence-output build.json
bin/rea inspect-evidence-bundle '{"path":"build.json","detail":"summary","filters":{"operation":"analyze_javascript_application"}}'
bin/rea evidence-import build.json
```

A bundle can contain a summary, its complete parent and the underlying inventory. Select the parent using its `evidence_id` in an `evidence-file` source. Bundle output refuses to overwrite files. CLI calls have separate sessions. Use `--evidence-bundle build.json` to resolve `retained-evidence` IDs in a new command.

RAILIT implements the REA v2 semantic digest, directory tree digest and core inventory identities. It checks record digests and reconstructed bundle manifests. Digests check consistency. A separate trust decision is needed for authorship. Question histories are checked when imported. JavaScript graphs, comparison results and projected views use smaller RAILIT-specific payloads. REA 7.1.0 accepted a three-record RAILIT bundle in a local interoperability check.

### Agents

`bin/rea setup` prints an MCP configuration using absolute paths to Ruby and the launcher. It leaves your agent configuration unchanged. `bin/rea mcp` starts the stdio server. Only connect trusted clients because they can read files accessible to your user, create extraction directories and write new evidence files.

Call `capabilities` for the supported operations. Use absolute paths with MCP. For example, `analyze_javascript_application` takes `input_path`. `inspect_artifact` takes `path`. Large analyses default to a summary in MCP. Pass the returned `delivery.source` to `inspect_analysis_view` with a page view, or request `detail: "complete"`. Retained records last until that connection ends.

### Investigation sessions

Use `open_binary` to select a file or directory in MCP. Inventory, inspection and extraction can reuse that target and reject changed input. `binary_session` reports local capabilities and evidence counts. `close_binary` releases the target. Record open questions with `record_unknown`, append revisions with `update_unknown` and include them in `export_evidence_bundle`.

Run `bin/rea --llms` for a command index or `bin/rea inspect-byte-entropy --schema --json` for an input schema. The default command output is TOON. Choose JSON, JSON Lines, YAML, Markdown, CSV or TSV with `--format json|jsonl|yaml|md|csv|tsv`. Use `--filter-output` to pick fields and `--token-count` for an estimate.

## Scope

| Input | What RAILIT reports |
| --- | --- |
| Files and directories | SHA-256, content nodes, paths, sizes, containment and file changes |
| ZIP, TAR, TGZ and packed ASAR | Inventory and optional verified extraction to a fresh directory |
| JavaScript, TypeScript and Electron | Static imports, literal dynamic imports and requires, exports, selected browser and IPC calls, local module traces |
| HTML and source maps | External script references and source filenames, with no network requests |
| ELF, PE and Mach-O | File-backed navigation and selected symbols, ELF notes and debug links, PE overlays and certificate metadata, Mach-O slices, load commands and function starts |
| SQLite | Offline schema and optional ordinary-table rows through `inspect-sqlite-database FILE --table NAME --row-limit 20` |
| Maven, Gradle, NuGet, VSIX, Python wheels, Cargo, Debian and OCI | Local package metadata, selected dependencies and member information |
| Apple resources | XML and binary plists, keyed archives, bundle metadata and crash reports |
| Go, Rust, Erlang and WebAssembly | Build records, embedded crate graphs, BEAM declarations and Core WASM interfaces |
| OpenAPI, safetensors and saved web observations | API declarations, tensor headers, HAR and Playwright metadata, PNG comparison |
| Arbitrary bytes | Streaming whole-file hash, printable text, Shannon entropy, windowed blocks and runs |

The port does not implement upstream decompilers, debugger integrations, device control, live capture, replay environments, agent installers, or all specialized formats and command options. JavaScript analysis uses Oxc and cannot resolve every alias or computed call. Inspected code is never intentionally executed.

Standard analysis accepts a file up to 128 MiB, up to 10,000 members and 256 MiB of expanded content. Individual source files over 2 MiB remain in the inventory with a parsing limitation. Links and unsupported archive members can prevent analysis. SQLite requires a standalone rollback-journal snapshot. The streaming entropy command supports up to 32,768 blocks per window. Saved evidence input is limited to 64 MiB.

## Verification

```sh
bin/rails test
bin/rails zeitwerk:check
script/parity --native
node --test test/starter.test.js
script/guide --check
```

The standalone JavaScript tests use the Node test runner and no npm packages. Edit [lessons.yml](config/lessons.yml) to update the in-app guide, then run `script/guide` to regenerate the Markdown version.

### Measured performance

One Apple Silicon Mac, Ruby 3.4.10 and REA 7.1.0 on Node 22.23.5. Each measurement includes process startup. One warmup preceded five fresh processes per engine with alternating launch order. Both analysis commands returned identical parsed JSON on every run.

| Command | Ruby median | REA median | Ruby peak RSS¹ | REA peak RSS¹ |
| --- | ---: | ---: | ---: | ---: |
| Plain version | 53 ms | 137 ms | 16.4 MiB | 65.9 MiB |
| Byte entropy, 1 MiB, JSON | 297 ms | 466 ms | 35.8 MiB | 126.8 MiB |
| Inspect Orbit Notes, JSON | 236 ms | 1,234 ms | 32.8 MiB | 212.5 MiB |

¹ Median process peak from macOS `/usr/bin/time -l`. Wall time used a monotonic clock. Both entry points ran directly without clearing filesystem caches. Results depend on the input and host.

```sh
ruby -e 'File.binwrite("sample.bin", Random.new(42).bytes(1 << 20))'
bin/rea inspect-byte-entropy sample.bin --json
bin/rea inspect-artifact examples/orbit-notes --json
```

## Credits

Based on [morluto/rea](https://github.com/morluto/rea) under the [MIT license](LICENSE). The [Electron](examples/notes-electron) and [browser](examples/notes-web) examples use the original tutorial files with a simplified web page. The guide links to each upstream case study and uses small, independent teaching exercises.
