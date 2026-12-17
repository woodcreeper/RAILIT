# How REA works

This guide covers the local artifact workflow in [REA 7.1.0][package], pinned to [9dbeed6][source]. REA is a TypeScript application for Node.js. It exposes a command line and a Model Context Protocol (MCP) server. Both can turn a local file or directory into records that another investigator can check.

## Inspect a notes export

With the upstream `rea` executable on your path, create a small export containing two copies of one note. Keep the output bundle outside the directory being measured.

```sh
work="$(mktemp -d /tmp/rea-notes.XXXXXX)"
mkdir "$work/notes"
printf '%s\n' 'Buy ginger' > "$work/notes/list.txt"
cp "$work/notes/list.txt" "$work/notes/copy.txt"

rea inspect-artifact "$work/notes" --evidence_output "$work/bundle.json" \
  --json --filter-output normalized_result.subject

request=$(printf '{"path":"%s/bundle.json","detail":"summary"}' "$work")
rea inspect-evidence-bundle "$request" --json
```

The first command prints the subject and saves the complete evidence. The second should report two records, one direct link and zero missing links. The `inspect_artifact` record points to `inventory_artifact`.

Open the inventory's `normalized_result.manifest`. The directory and the note account for two content nodes. The root, `list.txt` and `copy.txt` account for three occurrences. Two edges connect the root to those names. Edit one copy and repeat with a fresh bundle path. The file contents now differ, so the graph gains a node and the tree digest changes.

## From request to result

1. The [launcher][launcher] selects a one-shot CLI process or the [MCP server][server]. The CLI accepts commands such as `inspect-artifact`. MCP exposes `inspect_artifact` through `tools/list` and `tools/call` over JSON-RPC using standard input and output or Streamable HTTP.
2. The [artifact contracts][contracts] define argument schemas, effects, prerequisites and results. The [application layer][execution] coordinates the reader and evidence delivery. The [composition layer][composition] connects those operations to providers.
3. The [inspection algorithm][inspection] embeds the inventory as a completed substep. It records the root manifest as an observation, then derives any hypotheses, contradictions and suggested follow-up operations. A suggested operation remains an unexplored branch until someone runs it separately.
4. In an MCP [session][session], use an absolute path for a one-off inspection. For repeated work on an archive, `open_binary` selects the target and `inspect_artifact` can then omit its path. `close_binary` releases the target and keeps the records in memory. `export_evidence_bundle` saves them for another session.

## What the identifiers cover

| Identifier | Inputs |
| --- | --- |
| Directory SHA-256 | The [tree digest][tree] starts with the algorithm name, a NUL byte, version 1 and a member count. Records sort by UTF-8 path bytes. Each contains a kind tag and length-prefixed relative path. Files add the raw SHA-256 digest and symlinks add the length-prefixed target bytes. |
| `art_`, `occ_`, `agm_` | [Graph identities][graph] distinguish a content digest from a location under the selected root. Occurrences include entry kind, logical path and a duplicate ordinal when needed. The manifest binds the root artifact ID to the graph digest. |
| `ev_` | [Evidence v2][evidence] hashes a [canonical JSON][canonical] projection of the subject identity, provider, profile, predicate type, operation, parameters, raw and normalized results, confidence, authority, environment, limitations, coverage, locations and links. A path included in parameters or results can therefore change the ID even when the file bytes stay the same. |

A [bundle][bundle] groups records with manifests and [unresolved questions][unknowns]. Each question revision carries its own digest and points to the previous revision. A record ID verifies the recorded content. Judging a claim also requires checking its authority, coverage and limitations.

## Limits that affect this workflow

- The [default reader limits][limits] admit up to 100,000 ZIP members. TAR defaults allow 1 MiB per extended header and 64 MiB of metadata.
- The [expansion budget][expansion] defaults to the larger of 256 MiB and 500 times the archive size. [Integrity checking][integrity] defaults to `fail`.
- The [agent result budget][budget] defaults to 32,768 bytes of compact JSON. For [CLI delivery][delivery], `--detail complete` requests the whole result and `--detail summary` requires `--evidence_output`. A summary can refer to a much larger retained record.

[source]: https://github.com/morluto/rea/tree/9dbeed6bccef36703e9bfb9838f77d4bfb13997d
[package]: https://github.com/morluto/rea/blob/9dbeed6bccef36703e9bfb9838f77d4bfb13997d/package.json
[launcher]: https://github.com/morluto/rea/blob/9dbeed6bccef36703e9bfb9838f77d4bfb13997d/scripts/rea.mjs
[server]: https://github.com/morluto/rea/blob/9dbeed6bccef36703e9bfb9838f77d4bfb13997d/src/main.ts
[contracts]: https://github.com/morluto/rea/blob/9dbeed6bccef36703e9bfb9838f77d4bfb13997d/src/contracts/artifactToolContracts.ts
[execution]: https://github.com/morluto/rea/blob/9dbeed6bccef36703e9bfb9838f77d4bfb13997d/src/application/ArtifactInspectionExecution.ts
[composition]: https://github.com/morluto/rea/blob/9dbeed6bccef36703e9bfb9838f77d4bfb13997d/src/composition/artifactSession.ts
[inspection]: https://github.com/morluto/rea/blob/9dbeed6bccef36703e9bfb9838f77d4bfb13997d/src/domain/artifactInspection.ts
[session]: https://github.com/morluto/rea/blob/9dbeed6bccef36703e9bfb9838f77d4bfb13997d/src/contracts/sessionToolContracts.ts
[tree]: https://github.com/morluto/rea/blob/9dbeed6bccef36703e9bfb9838f77d4bfb13997d/src/domain/directoryTreeDigest.ts
[graph]: https://github.com/morluto/rea/blob/9dbeed6bccef36703e9bfb9838f77d4bfb13997d/src/domain/artifactIdentity.ts
[evidence]: https://github.com/morluto/rea/blob/9dbeed6bccef36703e9bfb9838f77d4bfb13997d/src/domain/evidence.ts#L491-L513
[canonical]: https://github.com/morluto/rea/blob/9dbeed6bccef36703e9bfb9838f77d4bfb13997d/src/domain/canonicalDigest.ts
[bundle]: https://github.com/morluto/rea/blob/9dbeed6bccef36703e9bfb9838f77d4bfb13997d/src/domain/evidenceBundle.ts
[unknowns]: https://github.com/morluto/rea/blob/9dbeed6bccef36703e9bfb9838f77d4bfb13997d/src/domain/residualUnknown.ts
[limits]: https://github.com/morluto/rea/blob/9dbeed6bccef36703e9bfb9838f77d4bfb13997d/src/domain/artifactReaderLimits.ts
[expansion]: https://github.com/morluto/rea/blob/9dbeed6bccef36703e9bfb9838f77d4bfb13997d/src/domain/artifactExpansionBudget.ts
[integrity]: https://github.com/morluto/rea/blob/9dbeed6bccef36703e9bfb9838f77d4bfb13997d/src/domain/artifactIntegrityPolicy.ts
[budget]: https://github.com/morluto/rea/blob/9dbeed6bccef36703e9bfb9838f77d4bfb13997d/src/domain/analysisResourceLimits.ts#L159
[delivery]: https://github.com/morluto/rea/blob/9dbeed6bccef36703e9bfb9838f77d4bfb13997d/src/cli/analysisEvidenceDeliveryOptions.ts
