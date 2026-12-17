# Railit

Railit is a local Ruby on Rails port of the read-only inspection and evidence workflows in [Reverse Engineer Anything](https://github.com/morluto/rea/tree/9dbeed6bccef36703e9bfb9838f77d4bfb13997d). Use it to see what shipped in a build, follow JavaScript imports, or compare two releases.

One Ruby engine serves a Rails UI, a CLI, and an MCP server. The CLI and MCP server skip Rails boot. There is no frontend build step, Node runtime, background worker, or database to set up.

## Start

With Ruby 3.4.10 and Bundler installed, run these commands from the checkout.

```sh
bundle install
bin/rea doctor
bin/rails server -b 127.0.0.1
```

Open [localhost:3000](http://127.0.0.1:3000). The initial report comes from scanning [Orbit Notes](examples/orbit-notes). Click a module to filter the table. **New analysis** accepts one file, including an archive. **Compare** takes a second file. Use the CLI for a directory.

Keep the server on loopback with a single process. Browser reports live in a session-scoped memory cache for up to an hour and may be evicted sooner. Export JSON to keep a record. Reports can include local paths, source literals, filenames and database contents. Review them before sharing.

## Terminal

```sh
bin/rea --help
bin/rea analyze examples/orbit-notes --json > app.json
bin/rea inspect-analysis-view '{"source":{"kind":"evidence-file","path":"app.json"},"view":{"kind":"page","collection":"modules","limit":2}}'
bin/rea trace-application-feature '{"application":{"kind":"evidence-file","path":"app.json"},"seed":{"kind":"module","value":"app.js"},"direction":"forward"}'
bin/rea inspect-byte-entropy examples/orbit-notes/app.js --block-size 256 --timings
```

For two builds, save both records outside the input trees. The comparison reads the saved evidence and leaves the original builds alone.

```sh
bin/rea inspect-artifact old.zip --json > old.json
bin/rea inspect-artifact new.zip --json > new.json
bin/rea compare-artifacts '{"left":{"kind":"evidence-file","path":"old.json"},"right":{"kind":"evidence-file","path":"new.json"}}'
```

Use `compare-application-versions` with the same request to compare import and export names by module path. Use `compare` with two bundle paths to compare evidence IDs. Commands that take a JSON request also accept a request filename or `-` for stdin.

### Evidence

```sh
bin/rea analyze-javascript-application examples/orbit-notes --detail summary --evidence-output build.json
bin/rea inspect-evidence-bundle '{"path":"build.json","detail":"summary","filters":{"operation":"analyze_javascript_application"}}'
bin/rea evidence-import build.json
```

A bundle can contain a summary, its complete parent and the underlying inventory. Select the parent using its `evidence_id` in an `evidence-file` source. Bundle output refuses to overwrite files. CLI calls have separate sessions. Use `--evidence-bundle build.json` to resolve `retained-evidence` IDs in a new command.

Railit implements the REA v2 semantic digest, directory tree digest and core inventory identities. It checks record digests and reconstructed bundle manifests. Digests check consistency, not authorship. Bundles with Unknown revisions are unsupported. JavaScript graphs, comparison results and projected views use smaller Railit-specific payloads. REA 7.1.0 accepted a three-record Railit bundle in a local interoperability check.

### Agents

`bin/rea setup` prints an MCP configuration using absolute paths to Ruby and the launcher. It leaves your agent configuration unchanged. `bin/rea mcp` starts the stdio server. Only connect trusted clients because they can read files accessible to your user.

Call `capabilities` for the supported operations. Use absolute paths with MCP. For example, `analyze_javascript_application` takes `input_path`. `inspect_artifact` takes `path`. Large analyses default to a summary in MCP. Pass the returned `delivery.source` to `inspect_analysis_view` with a page view, or request `detail: "complete"`. Retained records last until that connection ends.

## Scope

| Input | What Railit reports |
| --- | --- |
| Files and directories | SHA-256, content nodes, paths, sizes, containment and file changes |
| ZIP, TAR and packed ASAR | One level of members, inspected in memory without extraction |
| JavaScript, TypeScript and Electron | Static imports, literal dynamic imports and requires, exports, selected browser and IPC calls, local module traces |
| HTML and source maps | External script references and source filenames, with no network requests |
| ELF, PE and Mach-O | Header metadata, CPU family where recognized and universal Mach-O slices |
| SQLite | Offline schema and optional ordinary-table rows through `inspect-sqlite-database FILE --table NAME --row-limit 20` |
| Arbitrary bytes | Streaming whole-file hash and Shannon entropy, windowed blocks and runs |

The port does not implement upstream decompilers, debugger integrations, device control, live capture, replay environments, agent installers, or all specialized formats and command options. Native results cover headers only. JavaScript analysis uses Oxc and cannot resolve every alias or computed call. Inspected code is never intentionally executed.

Standard analysis accepts a file up to 128 MiB, up to 10,000 members and 256 MiB of expanded content. Individual source files over 2 MiB remain in the inventory with a parsing limitation. Links and unsupported archive members can prevent analysis. SQLite requires a standalone rollback-journal snapshot. The streaming entropy command supports up to 32,768 blocks per window. Saved evidence input is limited to 64 MiB.

## Verification

```sh
bin/rails test
bin/rails zeitwerk:check
```

On one Apple Silicon Mac, a 1 MiB deterministic input produced equal parsed JSON for `inspect-byte-entropy --json` in both CLIs. This measures a single workflow including process startup. Each invocation was a new process with no attempt to clear filesystem caches.

| CLI | First run | Median of next 3 | Median CPU, user + system | Median peak RSS |
| --- | ---: | ---: | ---: | ---: |
| Railit, Ruby 3.4.10 | 219 ms | 225 ms | 210 ms | 27.7 MiB |
| REA 7.1.0, Node 22.23.5 | 627 ms | 415 ms | 520 ms | 124.3 MiB |

Measured with a monotonic clock and macOS `/usr/bin/time -l`. RSS is the reported process peak. Aggregate process-family memory and agent tokens were not measured. Both results were 14,683 bytes. Reproduce the input with `ruby -e 'File.binwrite("sample.bin", Random.new(42).bytes(1 << 20))'`.

Based on [morluto/rea](https://github.com/morluto/rea) under the [MIT license](LICENSE).
