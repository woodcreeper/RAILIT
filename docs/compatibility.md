# Engine compatibility

The default CLI, MCP server and website run the Ruby implementation. The optional `--compat` switch replaces the CLI process with a linked build of [REA 7.1.0](https://github.com/morluto/rea/tree/9dbeed6bccef36703e9bfb9838f77d4bfb13997d). This preserves REA’s own argument parsing, stdio and exit status. The web server has no route into this mode.

## Link the reference implementation

Use a trusted checkout. These commands were tested with Node 22.23.5 and npm 11.21.3. Start in the RAILIT directory. Skip the clone and build steps if the pinned checkout is already built.

```sh
git clone https://github.com/morluto/rea.git ../rea
(
  cd ../rea &&
  git checkout --detach 9dbeed6bccef36703e9bfb9838f77d4bfb13997d &&
  HUSKY=0 npm ci --ignore-scripts --no-fund --no-audit &&
  HUSKY=0 TURBO_TELEMETRY_DISABLED=1 npm run build:cached
)
bin/link-rea ../rea
bin/rea --compat --version
bin/rea --compat inspect-artifact examples/orbit-notes --json
```

The link records the resolved Node executable and local checkout in ignored `tmp/rea-compat.json`. Remove that file to unlink. Relink after changing the runtime or moving either checkout. The launcher checks the Git revision and the presence of the built catalog. That check cannot authenticate local edits or generated files. Only link a build you trust. No agent profile is modified.

## Check coverage

Search the [MCP tool index](tools.md) for a particular name, or run `script/parity --native --missing` from a Ruby-only checkout. It starts RAILIT over stdio and compares its actual tool list against [the pinned catalog](../config/rea_tools.txt). It does not execute any listed tool. CI checks that the index and shared tool count agree with the registry. Run `script/tool-index` after changing the registry.

With the reference checkout linked, `script/parity` compares live CLI help, tools and prompts from both processes. Add `--missing` to print the upstream-only names. Run `script/compare-fixtures` for the five CLI examples and `script/compare-mcp` for 21 stdio calls. The latter compares complete structured responses, including IDs and a query against retained evidence. It uses only local example files and temporary synthetic inputs. These checks cover specific inputs, including two views of the same file.

| Advertised surface | REA | Ruby | Same names |
| --- | ---: | ---: | ---: |
| CLI commands | 231 | 124 | 74 |
| CLI names including integrations | 233 | 124 | 75 |
| MCP tools | 289 | 118 | 114 |
| MCP prompts | 6 | 6 | 6 |

A name match is a discovery check. It gives no guarantee of identical defaults, output, failure modes or optional provider behavior. All six prompt texts are available in Ruby. Some refer to tools available only in REA. Ruby adds `analyze`, `capabilities`, `inspect_evidence_bundle` and `inventory_artifact`. The linked process advertises the original catalog and is excluded from Ruby coverage.

See [Using the Ruby tools](native.md) for examples, host requirements and partial support. `script/import-contracts ../rea` refreshes input definitions from a trusted build of the pinned revision. It retains only the declared subset of options. Tool registration and execution live in [Session](../lib/rea/session.rb). Adding an input definition alone cannot expose a tool.

## Implementation differences

- The Ruby path focuses on local static inspection, archive inventories, selected metadata, JavaScript, SQLite, evidence, question history, comparisons and exports. Its MCP transport uses stdio. The original runtime still supplies the larger provider and integration ecosystem. External providers, devices and platform-specific runtimes retain their own prerequisites. The full catalog has not been exercised end to end.
- The Ruby JavaScript graph and comparison views are smaller projections. Native navigation uses file-backed regions and declared symbols. Metadata limits, default summary selection, malformed-input handling, display formatting and provenance can differ. For example, the plist reader launches no Apple utilities, so its command provenance is empty. Token counts are estimates.
- The native change report currently accepts artifact comparisons with retained sources. Upstream can also combine function and process comparisons. Ruby does not collect a live trace or automatically open an investigation question when behavior remains unknown.
- The original engine has its own behavior, limits and side effects. There is no silent fallback. Use the native path for the documented local workflows, then select the original engine explicitly when needed.
