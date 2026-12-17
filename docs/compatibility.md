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

Run `script/parity` to compare CLI help and the advertised MCP tools and prompts from both processes. Add `--missing` for the upstream-only names. Run `script/compare-fixtures` to check actual parsed results on included local examples.

| Advertised surface | REA | Ruby | Same names |
| --- | ---: | ---: | ---: |
| CLI commands | 231 | 35 | 22 |
| CLI names including integrations | 233 | 35 | 23 |
| MCP tools | 289 | 29 | 25 |
| MCP prompts | 6 | 6 | 6 |

A name match is a discovery check. It gives no guarantee of identical defaults, output, failure modes or optional provider behavior. All six prompt texts are available in Ruby. Some refer to tools available only in REA. Ruby adds its own tools such as `analyze` and `capabilities`. The linked process advertises the original catalog. A linked Node process does not count toward Ruby coverage.

## Implementation differences

- The Ruby path focuses on local static inspection, archive inventories, selected metadata, JavaScript, SQLite, evidence, question history, comparisons and exports. Its MCP transport uses stdio. The original runtime still supplies the larger provider and integration ecosystem. External providers, devices and platform-specific runtimes retain their own prerequisites. The full catalog has not been exercised end to end.
- The Ruby JavaScript graph and comparison views are smaller projections. Native binary analysis reads headers. Metadata limits, malformed-input handling, display formatting and provenance can differ. For example, the plist reader launches no Apple utilities, so its command provenance is empty. Token counts are estimates.
- The original engine has its own behavior, limits and side effects. There is no silent fallback. Use the native path for the documented local workflows, then select the original engine explicitly when needed.
