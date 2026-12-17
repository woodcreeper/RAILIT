# How the RAILIT builder works

A rebuild starts with a small, testable claim. For example, “The notes export has two columns and a comma in a title stays inside one cell.” The [guide](how-to.md) turns claims like this into repeatable checks. [REA](rea.md) supplies the original investigation model. The builder, templates and downloadable applications are additions in RAILIT.

## From input to application

1. **Inspect.** A local POST to `/rebuilds` accepts a brief of up to 2,000 characters, a file of up to 128 MiB, or both. [Analysis](../lib/rea/analysis.rb) hashes the file, inspects its format and builds evidence. Archive members are read in memory, one level deep. The web interface never launches an uploaded program.
2. **Extract clues.** [Source](../app/models/rebuild/source.rb) reads structure from supported files. A note editor may have one text area, a word-count export, or a title naming its purpose. Those clues can suggest a behavior. A function name alone cannot establish its runtime effects.
3. **Plan.** [Planner](../app/models/rebuild/planner.rb) recognizes common requests, quoted titles, named fields, durations, themes, counter starts and increments. Explicit field lists select a record editor. On eligible Macs, an ambiguous brief can go to [Apple’s on-device model](../script/plan.swift) for a structured suggestion. It receives only the brief, including text supplied in a .txt or .md file. The app accepts only supported behaviors. Set `RAILIT_MODEL=off` to use rules alone.
4. **Generate.** [Rebuild](../app/models/rebuild.rb) combines one HTML shell with the selected JavaScript behavior and a JSON-escaped plan. It never interpolates the uploaded program into the generated code. The preview runs in an isolated iframe without same-origin access or network requests. A new random storage key isolates each build.
5. **Verify.** Compare the included feature list with the requested behavior. Try an ordinary input, an edge case and a reset. Use the report to separate observations from guesses. If no behavior fits, the builder asks for a narrower brief and links to any available report.

## What a file contributes

| File | Clues | Limits |
| --- | --- | --- |
| HTML | Title, labels, placeholders, checkboxes, text areas | Static controls only. Password and hidden inputs are excluded. |
| JavaScript or TypeScript | Module names, selected imports, exports and calls | Oxc parses syntax. Some JavaScript CSV writers also expose a recognizable literal header. Dynamic behavior needs a separate test. |
| CSV | A single physical header row | UTF-8, up to 64 KiB. The builder ignores data rows. |
| JSON | Keys of the first object in an array | Small UTF-8 arrays. Values stay out of the generated form. |
| SQLite | Column names of the first ordinary table in name order | Use a standalone rollback-journal snapshot. The builder skips the id column and never samples rows. |
| ZIP, TAR, TGZ, packed ASAR | Member names and supported structures | One level. Large or ambiguous projects may need an explicit brief. |
| Markdown or text | A written brief | Up to 8 KiB, UTF-8. |
| ELF, PE, Mach-O | Header, architecture when recognized, byte distribution | Describe the behavior separately. A header cannot reconstruct the source code. |

HTML, JSON and script readers have a 2 MiB per-file parsing budget. Form output is limited to 16 distinct labels of up to 60 characters. Text labels can contain sensitive information. Review the result before sharing it.

## What ships

The HTML works by itself. The ZIP contains the identical HTML and a minimal Rails app with a root route serving that page. The server uses no database. Entries live in browser storage when available. Browser storage for local files varies by browser. Run the included Rails server for a stable origin. A saved build may be downloaded again until it expires. The spec records the prompt, chosen behavior, features, observed clues and source SHA-256 when available.

The builder produces a single notes editor, checklist, counter, countdown or searchable collection, plus the dedicated lessons. A mixed request can yield a subset of the requested features. The output is a new implementation of the listed behavior. Original code, assets, accounts, backends, synchronization and arbitrary binary algorithms are outside this generator.

## Data lifetime

Use a single Rails process bound to loopback. The app uses session-scoped in-memory keys with an hour of retention and a 96 MiB cache shared across all sessions. Eviction and process restarts can remove reports earlier. Uploads use temporary files during processing. Reports can contain names, paths, literal strings, schema definitions and selected metadata. **Forget report** removes cached evidence. **Delete preview** removes the build and its linked report. Downloads and browser storage remain under your control.
