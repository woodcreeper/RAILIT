# Desktop app environments from a request

Use this when someone asks for an environment of a Linux desktop app with a
task, such as "Build me an Inkscape environment where the agent changes a
poster's headline and saves it". You are the building agent: you drive the
app on a build computer through REA's MCP tools, write the task, export the
bundle and witness it in a fresh computer. REA runs no model. The tools are
MCP-only and need a Linux host with Docker, agentenv and REA's packed
runtime. When a start reports one missing, tell the person to run
`rea doctor --provider desktop_build` and apply its fixes, or
`rea setup --client <client> --desktop-build` and restart the client, and
stop.

For the whole build:

- Drive the app only with `act_on_build_computer`. Never script it, run
  commands in the computer or write its files another way. The one command
  you write for the computer is a task's reader, which REA runs to check a
  file; it never makes the seed or the edit.
- Ask the upfront questions once, then work on your own. Pause only when
  blocked.
- The seed's content is synthetic. Never put real personal data in it.
- Close every computer you start, on success and on failure.
- Note the time you start; the report gives the build time.

## Ask once, upfront

In one message, ask only what the request leaves open, and keep the list for
the report. Skip each question the request answers; when it answers them all,
start without asking:

1. The app and the task, if either is unclear: what changes, in which
   document.
2. Whether they have a starting file of their own; otherwise you make one.
3. Whether they want the tasks measured after the witness: with which
   model, within which budget, and whether to harden a task until it lands
   in the band.
4. If so, whether they want to review the tasks before those solves.

When you cannot ask, as in a headless `claude -p` run, do not stop: take
these defaults for whatever the request leaves open, say which you took in
your first message and in the report, and go on. Install from the Ubuntu
archive, make a synthetic seed, skip the review, and measure each task
within $4 in all, with the model the request names, without hardening.

## When you are blocked

*This section is omitted from the local edition.*
<!-- omitted -->

## Sign-in and licence state

*This section is omitted from the local edition.*
<!-- omitted -->

## Choose the install

The computer is Ubuntu 24.04 (noble) on this host's architecture only. Use
the first source that has the app:

| Source                       | `install`                                                                                   |
| ---------------------------- | ------------------------------------------------------------------------------------------- |
| Ubuntu archive               | `{"kind": "archive", "package": "inkscape"}`                                                |
| PPA or vendor apt repository | `{"kind": "apt_repository", "package", "uri", "suite", "components", "key_file"}`           |
| `.deb` by URL                | `{"kind": "package_file", "url", "sha256", "architecture", "dependencies"}`                 |
| AppImage by URL              | `{"kind": "appimage", "url", "sha256", "architecture", "extra_packages"}`                   |
| Tarball by URL               | `{"kind": "tarball", "url", "sha256", "architecture", "program", "name", "extra_packages"}` |

- A PPA's `uri` is `https://ppa.launchpadcontent.net/OWNER/NAME/ubuntu`,
  `suite` `noble`, `components` `["main"]`. `key_file` is the repository's
  signing key saved on this host; for a PPA, fetch it from
  keyserver.ubuntu.com by the fingerprint its Launchpad page shows.
- When the app exits at launch for want of a runtime piece its package does
  not install, start a new build computer with that package in
  `extra_packages`, up to 16 archive names; the export installs them too.
  MyPaint needs
  `{"kind": "archive", "package": "mypaint", "extra_packages": ["librsvg2-common"]}`
  for its SVG icons, and Freeplane `["openjdk-17-jre"]`, since its launcher
  refuses noble's Java 21. Name one up front, too, when a package the app
  only recommends holds its content, such as QElectroTech's element library
  `qelectrotech-data`, without which no component can be placed.
- Take the `.deb` path only when the app is not in the archive at all, not
  to add a package. Ask the requester for its URL and SHA-256; do not fetch
  a vendor's download page yourself. List its `Depends` as `dependencies`,
  with any runtime piece it lacks: it installs with the network off.
- Take an AppImage or a tarball only when no package has the app. Pin it by
  the release file's URL for this host's architecture and the SHA-256 its
  project publishes, such as a GitHub release asset's digest or the
  release's `SHA256SUMS`; ask the requester when the project publishes none.
  The computer downloads it when the bundle is put, refuses other bytes, and
  unpacks it under `/opt/rea-apps/<desktop_entry>` with the network off; the
  export downloads the same file.
- An AppImage installs its own desktop entry, so `desktop_entry` is the
  `.desktop` file at the top of the image, such as FreeCAD's
  `org.freecad.FreeCAD`. A wrong name fails the start with the entries the
  image has: start again with one of them. The image brings its libraries,
  so `extra_packages` is rarely needed; FreeCAD 1.1.4's needs none.
- A tarball has no entry of its own. `program` is the program's path inside
  the archive, such as `firefox/firefox`; REA writes an entry named
  `desktop_entry` that runs it with the files it opens, and `name` is what
  the Applications menu shows. A tarball uses the computer's libraries: name
  what its program lacks in `extra_packages`. gzip, bzip2 and xz archives
  are read, zstd ones are not.
- Flatpak and snaps are not supported: say so and stop. Flatpak's sandbox
  needs user namespaces the computer's container does not grant, so a
  Flathub app installs but never opens; ask for the project's AppImage,
  tarball or `.deb` when it ships one. An archive package that only installs
  a snap, such as noble's `firefox`, counts as a snap. A package with no
  build for this host's architecture (some PPAs are amd64 only) cannot be
  installed either.
- `desktop_entry` is the package's `.desktop` file name under
  `/usr/share/applications` without `.desktop`, such as
  `org.inkscape.Inkscape`. Add `window_class` when you know it; Inkscape's
  is `Inkscape`. AbiWord's entry is `abiword` and its class `Abiword`.
- To find the entry, read the package's file list: its page on
  packages.ubuntu.com, or `apt-get download PKG && dpkg -c PKG_*.deb` where
  apt runs. The entry may ship in a companion `-data` or `-common` package,
  as Planner's in `planner-data`: read that package's list too. The entry's `StartupWMClass` may not be the window's real
  class, so do not take `window_class` from it: MuseScore 3's says
  `mscore3`, its window's is `MuseScore3`. The export uses the class the
  capture saw.

## Drive the app

*This section is omitted from the local edition.*
<!-- omitted -->

## Build the seed and the edit

1. `start_build_computer` with
   `{"source": {"kind": "request", "desktop_entry": ..., "install": ...}}`.
   The first start of an app builds its image, and starts at the same time
   on this host wait for each other; either can take minutes. A failed
   start returns the build's error: fix the request, or stop when the
   install cannot work, and close any `computer_id` the error names.
2. `start_build_capture`. It returns once the app's window is open. A
   `package_lists_error` may stop the capture finding the package's
   sources; the export says when that matters. When the app exits before
   its window opens, the error gives its exit code and the end of its
   stderr, which may name what it lacks, such as an icon loader or a Java
   runtime: close the computer and start a new one with that package in
   `extra_packages` (see Choose the install), or stop as for an install
   this flow cannot do.
   - REA counts a file as the app's document only when the app's window
     title shows its file name or `~/` path. When the title shows something
     else, such as MuseScore's score title, pass the path you will save the
     document at in `state_paths`, relative to the home:
     `{"computer_id": ..., "state_paths": ["Documents/MuseScore3/Scores/Morning_Song.mscz"]}`.
     It need not exist yet. Add the app's settings folder when its name
     differs from the app's, such as `.config/MuseScore`, so the seed keeps
     the dismissed first-run dialogs. Do not pass the document as a launch
     argument to make REA see it: `state_paths` is the way. gLabels' title
     leaves out the file's extension and Grisbi's shows the entity's name,
     so both need it.
   - An app whose document is a folder of pages, such as a Zim notebook
     (`Notebooks/Notes`, a `.txt` file per page), never shows a file in its
     title: pass the folder in `state_paths`. Every page in it is then a
     document, so the bundle opens none at launch and the app starts where
     it keeps its place; check the page the task changes.
3. Make the seed through the app and save it from the app under
   `~/Documents`: build the document in the app, or write its source where
   the app edits its format as text, then save it again from the app. Make
   it look real but synthetic: the thing the task changes, plus a few things
   the change must leave alone. Keep it to one document: the bundle's app
   opens the seed's document at launch only when there is exactly one, and
   otherwise starts on its own screen. For a starting file of the requester's,
   read it here and rebuild it in the app with synthetic data in place of
   personal data; REA cannot copy a file into the computer.
   - An app that keeps its own data and saves after every change, such as
     Osmo's contacts in `~/.local/share/osmo/contacts_records.xml`, has no
     document: that state is the seed. Build it in the app and mark `seed`
     once the app has written. To see whether it has, mark a throwaway
     checkpoint, such as `probe-1`, and read its `changed_files`: up to ten
     files that changed since the checkpoint before, those a window title
     named first, then those under `state_paths` and those the app held
     open, caches last, with `more_changed_files` counting the rest.
   - The app's own compressed format works when it is gzip, such as
     Gnumeric's `.gnumeric`, Dia's `.dia` or Inkscape's `.svgz`: REA reads
     the document inside, and checks point into it as into the same
     document uncompressed. Compression may be off by default: Dia's
     "Compress diagram files" is unticked, which REA reads as plain XML. A format REA reads as binary, such as one
     compressed with xz, has no view: save in a format the app offers that
     REA reads, then reopen the file once and check that a plain Ctrl+S
     keeps that format. When the task is about the app's own binary
     format, such as GIMP's `.xcf` or Blender's `.blend`, keep it and check
     it through a reader (see Read a binary file with a reader).
4. Only once the seed is saved, `mark_build_checkpoint` with name `seed`.
5. Make the change the task asks for, as a user would, and save it.
6. Only once the change is saved, `mark_build_checkpoint` with name `end`.
   For more tasks in this environment, make each next task's change on top
   of the last as a user would, save it, and mark `end-<task name>`, such as
   `end-add-bread`. Each task is checked at its own end, so its checks must
   not read what a later task changes, and a solving agent starts each from
   the seed, so a task must not need an earlier one done first.
   Then, for each task you can, make a near miss of its change on top, a
   plausible wrong edit such as a typo or a wrong number, save it and mark
   `near-<task name>`: the export refuses a task whose near miss passes every
   check. Take the near misses after the last end, since each later draft
   starts from the end before it.
7. `stop_build_capture`. Read `draft.files` (each file that changed, with
   its net change and its `values`), `draft.task.checks` (suggested
   checks), `draft.guards`, `draft.notes` and `limitations`; each
   `later_drafts` entry is the same for one later task, from the end
   checkpoint before its own, so it shows only that task's change. When
   `draft` is null, read `draft_refusal` first: a missing `seed` or `end`
   checkpoint means capturing again on a new build computer, while a failed
   draft command names its own cause to fix. If a declared secret was used,
   automatic drafting is withheld: write the task manually and export it.
   When `draft.files` is empty,
   `draft.notes` says why:
   - `no_change`: nothing was saved between `seed` and `end`. Capture again
     on a new build computer, and save before marking `end`. When the app
     keeps the task's state only on screen, such as a calculator's result,
     judge the screen instead (see Judge the screen).
   - `unowned_changes` with `no_document`: the app saved your document
     where REA did not count it as the app's. Its `files` list what changed,
     with their roles; the document is among them. Close the computer and
     capture again on a new one with that path in `state_paths`; the export
     refuses a check on a file outside the owned paths.
   - `uncheckable_changes`: the app saved the change in dconf, as gedit does
     its preferences, and no check reads dconf. Saving again does not help:
     choose a change the app saves in a file, and capture again on a new
     build computer, or judge the screen (see Judge the screen).
   - `unreadable_changes`: a dconf database changed but REA could not read
     it; `error` says why. This is not evidence the app saved there: report
     the error rather than changing the task.

   A note with a `file` says why that file's suggestions are thin:
   - `by_position`: only position names what changed; its `elements` lack
     a naming attribute. Name a record that keeps its fields as child
     elements by one of them, as Osmo's contact by
     `[name=contact][>first_name=Delphine]`, a JSON record by a field
     inside it, `[>data/Title=…]` (`~1` for the `/` inside a pointer), or
     an element by an id its child carries, `[>object@id=…]`; count records
     with `member_count`, `matching` `[name=contact]`; otherwise check an
     ancestor's text, or give the element an id in the app and capture again.
   - `view_state_only`: every change is view state, a renumbered id or a
     time the app stamps, and its `pointers` are the checks kept. The edit
     was likely not saved: capture again and save it before `end`.
   - `long_text`: the element's text is too long to check whole; check a
     phrase in it with `text_contains`.
   - `cut_view` or `unreadable_view`: REA's view holds only part of the
     file, or none a check can read, such as a binary format (step 3). For
     a binary file, read it with a reader (see Read a binary file with a
     reader).

## Write the task

Write `{"name", "prompt", "checks"}` from the draft and what you did, one
per task, each with its own name.

- `name`: lowercase letters, digits and hyphens, not `smoke`.
- `prompt`: what the requester wants, in their words and the app's terms,
  starting with the app's name, naming the document as a user would and
  ending with saving it: "In Inkscape, change the poster's headline in
  Documents/poster.svg to Summer Bake Sale and save it." Name the app: the
  solving agent's own shell cannot see the computer's files, and the app's
  name sends it to the screen. Leave saving out for an app that saves on its own, after every change
  or a few seconds after the last one, such as Osmo or Gnote: grading waits
  until the app's files have held for 3 s, so the solving agent need not
  wait for the save. A save more than 3 s after the agent stops is still
  missed; name such an app in the report. Never say how the file stores it,
  and never give the checks.
- Checks are file-based: content checks that prove the edit, never only that
  a file exists or changed. Start from the suggestions; keep those that say
  what the user did and drop what follows from how the app saves.
- Compare exact values, so a typo or a wrong number fails.
- Read each file's `values` before writing checks: every value the change
  added, changed and removed, with `before` and `after` (an uncut scalar, or
  a preview cut at 600 characters) at the pointer a check names it by. Copy
  the pointer. Copy `after` into `value` only when it is an uncut scalar: a
  string without a trailing `…`, a number, or a boolean. Compact XML and a
  JSON array or object are preview strings, so a `value_equals` check needs
  the structured value from the file's view, and element text uses
  `text_equals` or `text_contains`.
  Only XML files, archives, JSON and key files have values: a text file's
  or SQLite database's `change` already lists its lines and rows.
  `refers_to` says what a number or id stands for, such as `category="44"`
  naming `<cat key="44" name="Groceries"/>`, or a new KMyMoney
  transaction's splits naming their account and payee; use it for the
  prompt's words. `alternatives` gives a changed value's pointer by the
  element's other names, such as a label beside an id, to pick another key
  without another export.
  Skip entries whose `note` is `by_position` (no check can use that
  pointer) or noise (`view_state`, `renumbered`, `volatile`,
  `timestamp`, `upkeep`, `layout`). `values_cut` means a limit left some out.
- Select elements by what they hold, never by position: SVG text by id,
  `/root/children/[name=g][@inkscape:label=Layer 1]/children/[name=text][@id=headline]/children/[name=tspan]/children/0`,
  or an ODF paragraph by style,
  `/entries/[name=content.xml]/view/root/children/[name=office:body]/children/[name=office:text]/children/[name=text:p][@text:style-name=Title]/children/0`.
  A selector must match exactly one element, so give the target a unique id
  or style in the seed. The draft's pointers already do this: a name-like
  attribute such as Scribus's `ANNAME` before a coordinate, and two
  attributes together where one is not enough, as a spreadsheet cell's
  `[@Col=3][@Row=2]`. Only an element's text is read by position, as
  `children/0`.
- When an app may split an element's text into runs, check it whole:
  `text_equals` (or `text_contains` for a value inside a sentence) on the
  element compares all its text, however it is split. Add
  `normalize_whitespace: true` when the app may reflow spaces. Example, an
  AbiWord paragraph by its stable id:
  `{"kind": "text_contains", "file": "Documents/memo.abw", "pointer": "/root/children/[name=section]/children/[name=p][@xid=6]", "value": "at 3:30 PM"}`.
  Point a text check at the paragraph or another element the edit keeps,
  never at a run such as AbiWord's `[name=c]`: a reopened document splits
  the text into several runs. The draft lists only what changed; an
  unchanged element is in `draft.guards` when it is a like sibling of a
  changed one, and otherwise use the app's usual numbering, such as another
  paragraph's `xid`, and let the export confirm it.
- In an ODS spreadsheet no attribute names a row: the draft names it by its
  label cell, `[name=table:table-row][>table:table-cell=February]`. Where no
  cell names it alone, name the sheet in the seed, and check its whole
  text: `text_equals` on
  `/entries/[name=content.xml]/view/root/children/[name=office:body]/children/[name=office:spreadsheet]/children/[name=table:table][@table:name=Q1 Sales]`,
  or a stretch of it with `text_contains`. Cell texts join with nothing
  between, so a row reads `February23100`.
- For a line added to free text, such as an item on a note's list, the
  draft compares the whole text with `text_equals`. This rejects longer or
  negated items, but can reject a correct edit with different ordering or
  spacing. Report that limitation when the task permits such variations.
- For a note placed by its own `x` and `y`, such as Xournal++'s `<text>`
  on a layer, the draft checks its text on the layer with `text_contains`,
  which passes wherever the user puts it, and guards each note it kept.
- Some apps keep text in an attribute, one element per run, such as
  Scribus's `<ITEXT CH=...>`: add `"text_attribute": "CH"` to `text_equals`
  or `text_contains` on the frame,
  `/root/children/[name=DOCUMENT]/children/[name=PAGEOBJECT][@ANNAME=Headline]`,
  to read its runs' values joined.
- When the draft shows no values or no checks, a scratch export can expose
  `envs/<env>/seed/` only after the task has at least one valid check: it must
  pass on the captured end state and fail on the seed. Before the first
  successful export, use `act_on_build_computer` to open the saved file in an
  available GUI text editor or viewer and inspect its actual representation
  without changing it. Use the visible saved content and the task's edit to
  write a check; an export refusal can also name the end state's value, such
  as `is "44", not "1"`. If the file cannot be inspected or expressed by a
  supported check, report the limitation instead of guessing a check.
- Where easy, add one check that the rest is untouched, such as another
  text's value the edit must leave alone. `draft.guards` offers them at
  their seed values, which the end holds too: a field on the nearest like
  siblings, one the user sets, such as Planner's `work`, before a default
  they all share; the text an addition kept; a text file's lines beside its
  new one. Copy one or two into `checks`; they pass on the seed, which is
  fine, since the export needs only one check to fail there.
- The draft suggests a decimal the app writes as text, such as `146.83`,
  as a number with `tolerance: 0.001`; keep the tolerance for any number
  you check that way.
- When the draft shows an XML document's changes as `lines`, REA read it
  as text, for example because its DOCTYPE declares entities. Selectors are
  impossible there, and `line_count` with `contains` only approximates a
  value: `3:30` also matches `13:30`. Bound it with neighbouring text and
  name the check as approximate in the report's limitations.
- Some apps save a document reloaded from disk differently from one typed
  in the same session: AbiWord wraps each new insertion in its own markup.
  Your build's end state hides this, which is why whole-text checks matter;
  expect the witness to show the real format.

The kinds and pointer rules are in
[the desktop tasks section](environments.md#pick-the-checks).

### Read a binary file with a reader

When the draft notes `unreadable_view` on a binary document, add a reader to
the task: the app's own headless command, which REA runs in the computer on a
private copy of the file, and whose output a check reads instead of the file.
Write it in the app's scripting mode, print each fact on a line starting
with `REA ` (with the space), and name the copy `{file}`:

- GIMP `.xcf`, layer names, as `lines`:

  ```json
  {
    "id": "layers",
    "file": "Documents/poster.xcf",
    "argv": ["gimp-console-2.10", "-i", "-d", "-f", "-b", "-"],
    "stdin": "(let ((image (car (gimp-file-load RUN-NONINTERACTIVE \"{file}\" \"{file}\")))) (for-each (lambda (layer) (display \"\\nREA layer \") (display (car (gimp-item-get-name layer)))) (vector->list (cadr (gimp-image-get-layers image)))) (newline))\n(gimp-quit 0)\n",
    "output": "lines"
  }
  ```

  checked with `{"kind": "lines_present", "file": "Documents/poster.xcf", "reader": "layers", "lines": ["layer Summer Sale"]}`.
  Script-Fu's prompt `ts> ` starts a line, so print a newline before each
  marked line, as `\nREA` does. A text layer's text is
  `(car (gimp-text-layer-get-text layer))`.

- Blender `.blend`, objects with their type and location, as `json`:

  ```json
  {
    "id": "objects",
    "file": "Documents/scene.blend",
    "argv": [
      "blender",
      "-b",
      "--factory-startup",
      "{file}",
      "--python-expr",
      "import bpy, json; print('REA ' + json.dumps({o.name: {'type': o.type, 'location': [round(v, 4) for v in o.location]} for o in bpy.data.objects}, sort_keys=True))"
    ],
    "output": "json"
  }
  ```

  checked with `{"kind": "value_equals", "file": "Documents/scene.blend", "reader": "objects", "pointer": "/Crate/location/0", "value": 2, "tolerance": 0.001}`.
  Print every value a check compares as a number or string a check can
  name, rounded where the app stores floats.
  Blender 4 shows its Quick Setup splash at every launch until its
  preferences are saved: with `.config/blender` in `state_paths`, confirm
  Quick Setup with Continue, save the preferences (Edit → Preferences, then
  Save Preferences in the menu at its bottom left), and read a probe
  checkpoint's `changed_files` for `.config/blender/4.0/config/userpref.blend`
  before `seed`, so solves start on the scene. Blender often takes the first click on a
  menu or a dialog's button only to focus it: click again.

- A format LibreOffice opens but REA cannot read, such as a legacy `.xls`,
  converted with `--convert-to`:

  ```json
  {
    "id": "cells",
    "file": "Documents/budget.xls",
    "argv": [
      "sh",
      "-c",
      "soffice --headless --convert-to csv --outdir out \"$1\" >/dev/null && sed 's/^/REA /' out/*.csv",
      "sh",
      "{file}"
    ],
    "output": "lines",
    "timeout_s": 120
  }
  ```

  Pass `{file}` to `sh -c` as an argument, as here, rather than inside the
  script.

The reader runs without the display, in a fresh home with the app's default
settings, so use the app's headless or batch mode; set `display: true` only
for an app that has none. It must exit 0 within `timeout_s` (60 s by
default, at most 300) and print at most 1 MiB. Pick facts the change sets and
the near miss gets wrong, such as a name or a number, not the app's whole
output.

Give the task the reader in `readers`, and each check through it `reader`
and the reader's `file`. `json` readers serve `value_equals`, `value_absent`
and `member_count`; `lines` readers `lines_present`, `lines_absent` and
`line_count`. The export runs the reader in the build computer on the seed
and the end: when a check through it fails on the end, the refusal shows
what the reader printed, and a reader that fails shows its error and the end
of its stderr. Fix the reader or the check from that and export again.

### Judge the screen

Only when no file shows the change, as when the draft notes `no_change`
because the app keeps its state on screen, write the task's checks as
screen judges: `{"id": "shown", "kind": "screen_judge", "question": "Does the
calculator's display show 8.568?"}`. A model, the judge, answers the question
on a screenshot three times, and the check passes when most answers are yes.

- REA keeps a screenshot at each checkpoint. Mark `seed` with the screen
  showing the state before the task, where the answer is no, and `end` with
  the change showing, where it is yes: the bundle ships both as the judge's
  examples.
- Ask about what the change makes visible, with exact values, so the near
  miss is a no: a result, a label, a selected item. Avoid what a window
  moved or a cursor blinking can change.
- The prompt asks to leave the result showing, since the judge sees only
  the screen when the agent stops.
- A task with screen judges holds only screen judges and no readers. The
  export refuses one when a file shows the change, and checks none of its
  questions: the witness does, running the bundle's own judge with the
  runner's model endpoint (`LITELLM_BASE_URL` and `LITELLM_API_KEY`, or
  `[model]` in `.agentenv/config.toml`) on a fresh screenshot at each stage.
  Without an endpoint the witness's check fails: say what to set and stop.
- The judge's model is `[model.roles] judge`, else `[model] default`, else
  `anthropic/claude-sonnet-5-5`. `agent-env run --judge-model` does not
  reach it. Each grade costs about $0.02.

## Export

`export_build_environment` with `tasks` and `directory`, the absolute path of
a new or empty folder here, such as `<home>/rea-builds/poster/bundle`. Each
entry of `tasks` is `{"task": ..., "end_checkpoint": ...}`: leave
`end_checkpoint` out for the task checked at `end`, and give
`end-<task name>` for each later one. The
export seeds what was saved at `seed`, replaces the computer's host name,
`user@host` and home path (a bare user name, such as AbiWord's author
`user`, stays), and checks each task against `seed`, its own end and its
`near-<task name>` when you took one. It refuses a task
unless at least one check fails on the seed, every check passes at its
end and one fails at its near miss, and says which task and why, such as a
pointer that names nothing at the end. A
check that the rest is untouched passes on the seed too, which is fine. On
a refusal, fix the task and export again, into another folder if that one
is no longer empty. The bundle's eval lists every task, so a run of the
bundle runs them all. A refusal naming a secret's handle means a file of the
bundle holds that secret, most often an app's sign-in or licence state in
the seed: do not work around it, but report it and stop. Keep
`seed_files`, `scrubbed_files`, `unscrubbed_files` and `limitations` for the
report.

The limitations name the folders the app wrote that the bundle neither owns
nor seeds, such as `~/.config/MuseScore`, so the app starts without them:
expect its first-run wizard, a tour or a "restore session?" question at every
boot. If the witness shows one, capture again on a new build computer with
those folders in `state_paths`, and dismiss the dialogs before `seed`. Lock
files the app holds while it runs, such as LibreOffice's `.lock` and
`.~lock.<name>#`, GnuCash's `<book>.LCK` or Grisbi's `.<file>.lock`, are
left out of the seed and listed after "Left out of the seed". An app can
still start fine yet refuse every save when a lock was seeded, so close the
document before `seed` where the app lets you (apps other than LibreOffice,
such as Rosegarden, also write `.~lock.<name>#` and autosaves beside a
document, and closing it covers them too), and treat "file is locked"
on a save in the witness as a seeded lock: delete it from the bundle's seed
and witness again in a new computer. In LibreOffice, own the profile
(`state_paths: [".config/libreoffice"]`) for a clean boot, and close the
document before `seed`, then reopen it from Recent Documents to make the
change: the export also leaves out the recovery list LibreOffice writes while
a document is open, which would start the bundle into document recovery. A
limitation naming `~/.config/dconf/user` as unread means the app's dconf
settings, such as a first-run tip you turned off, are not seeded: capture
again on a new build computer. The limitations also name seeded WebKit,
Chromium or QtWebEngine storage and caches; when the witness's boot is clean,
list them in the report.

Keep the build computer open until the witness holds: a task fix exports
again from it.

## Witness

Witness each task in its own fresh computer of the bundle, from the prompt,
as a solving agent would; a computer is witnessed once, so the steps below
repeat for each task, each with its own record folder. Do not replay the build's actions or coordinates, and do not
check between stages to steer the edit: a solving agent never sees the
checks. Give every `check_build_task` the task exactly as exported.

1. `start_build_computer` with
   `{"source": {"kind": "bundle", "path": "<bundle>"}}`, adding
   `"settings": {"<variable>": "<handle>"}` for each of the export's
   `withheld_files`, or the deploy is refused for want of them, and agentenv
   keeps that bundle's build failed, so start from a fresh copy of it. The app starts
   with the seed's files in place and opens the seed's document when the
   seed holds exactly one and the app takes a file. When the export's
   `limitations` say it opens no document, open it from the prompt's path,
   as a solving agent would. Take a `wait` screenshot first, since the
   desktop may not have drawn yet. When the start fails because the
   computer never got ready, and its error names lock files in the bundle's
   seed, delete them from the bundle and start again.
2. `check_build_task` with `stage: "seed"` and `directory`, the absolute
   path of a new or empty folder for the record. A check must fail.
   Recording starts. Later stages take no `directory`.
3. Do the task from the prompt with `act_on_build_computer` and save.
   `check_build_task` with `stage: "after_edit"`: every check must pass.
   Each check waits until the app's files have held for 3 s, as the
   bundle's verifier does, so an app that saves on its own needs no wait of
   yours. A result with `settled: false` means the files were still
   changing at the 15 s bound, and `read_cut: true` that a slow read was
   still running there.
4. Make a near miss on top of it: a plausible wrong edit, such as a typo or
   a wrong number, and save. `check_build_task` with `stage: "near_miss"`:
   a check must fail.
5. `act_on_build_computer` with `action: "reset"`, then `check_build_task`
   with `stage: "after_reset"`: a check must fail again.
6. The last stage ends the witness: `witness.record` has the verdict, the
   path of `witness.json` and the recording's segments in `directory`.
   `close_build_computer` on the witness computer.

A stage that does not hold ends the witness as `failed`. Read each check's
result and decide:

- `after_edit` failed though the saved file is right: the check is brittle.
  Fix it, export again and witness in a new computer.
- `after_edit` failed because your edit was wrong: witness again in a new
  computer; a computer is witnessed once.
- `near_miss` passed: the checks are too loose. Tighten them, export again
  and witness again.
- `after_reset` passed: the reset did not restore the seed. Report it as a
  limitation.

Stop after three witnesses of a task and report what still fails.

## Measure

Only if the requester asked for it, or by the headless default above. If
they wanted to review the tasks first, show them each prompt and checks and
wait for their approval. Then `measure_build_task` each task with `bundle`,
`task`, `model` and `budget_usd`, its share of the budget. It runs the task
in fresh computers, 3 times, then 2 more unless they passed none or all, and
keeps a task that passes 1 to 3 of 5 (`band: "in_band"`). It stops before a
solve the largest cost so far would take past the budget, and writes the
record into the bundle's `difficulty.json` and README. The solver needs a
model endpoint where REA starts: `LITELLM_BASE_URL` and `LITELLM_API_KEY`, or
`base_url` and `api_key` under `[model]` in `.agentenv/config.toml`; when the
measure says a solve did not run for want of one, tell the person what to
set and stop. Read the result's `failures_per_check` and each solve's
`failed_checks` before calling a task hard: a check that fails in most failed
solves while the app shows the right change is brittle, so fix the check,
export and witness again, rather than count it as difficulty.

## Harder tasks

When the requester wants tasks worth evaluating or training on, harden a
task that came out `too_easy` and measure it again, within the budget. The
solver sees and fixes its slips on screen, so one edit with the value in the
prompt is solved almost every time; in measurements on TreeLine with a Sonnet
5.5 solver (2026-11-10), so were one more dialog, a conditional move of seven
records, and ten corrections read from a second document and applied across
the list. Try, one at a time, measuring each:

- A longer chain of exact edits than that, each a value the checks compare
  whole, so one slip in the chain fails the task.
- Facts read in one view and used in another: values the solver must read
  from a second document the app opens, or from another record, rather than
  from the prompt, such as "the same year as The Quiet Glacier's".
- Distractors beside each target: records with near-identical names or
  values, and a guard check on each that it stays as it was.
- Mistakes that do not show once saved: a value the app displays rounded or
  formatted unlike what it stores, or an edit the app keeps only when its
  field loses focus.

Stop when the budget left cannot cover 3 solves of the hardened task, and
report the bands measured.

Each hardened task stays sound: its checks still fail on the seed and pass on
its end, its near miss fails, and another valid way of doing it passes, so
check values, never the order or method the solver used. Put the second
document in the seed. Count records with `member_count` and check each
value by a selector that names its record, since no check joins two records.

## Close and report

`close_build_computer` on every computer still open, also after a failure.
If a close fails, call it again; if it still fails, tell the requester what
is left.

Report:

- the bundle path and the environment name;
- each task's name, prompt and end checkpoint;
- each check, and why it proves the edit and fails the near miss, and each
  reader's command;
- each task's witness stages with their results, the verdict, and the paths of
  `witness.json` and the recording;
- the seed's contents: `seed_files` and what each holds;
- `scrubbed_files` and `unscrubbed_files`; an unscrubbed file still names
  the host or user, so it needs review before sharing. `recompressed_files`
  are gzip seeds whose headers were cleared, their content unchanged: give
  their count;
- limitations: the capture's, the export's and anything you could not do;
- each measured task's band, passes of finished solves, turns, cost and
  failures per check, from `difficulty.json`;
- the build time and the questions you asked.

Never publish or share the bundle yourself.
