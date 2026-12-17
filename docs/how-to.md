<!-- Generated from config/lessons.yml by script/guide -->
# How to RAIL anything

**LOVE IT? WANT IT? DREAM IT? RAILIT.**

Flip It and Reverse It.

[Start RAILIT](../README.md#start) and open the [interactive guide](http://127.0.0.1:3000/how-to). Choose an exercise, try it, and check your result against the prediction below. Links to REA lead to the original case studies.

## Your first build

1. Describe a single behavior or drop a file into the [builder](http://127.0.0.1:3000). Try the [sample CSV](../examples/sightings.csv) or [Orbit Notes HTML](../examples/orbit-notes/index.html). A brief can name the feature you want to keep and the change you want to make.
2. Choose **RAIL it**. Check the included behavior and open the inspection report to see what came from your file. If the file alone gives too few clues, name a supported feature in the brief.
3. Test the examples below. Try changing one input at a time. The preview resets on reload.
4. Save **Download HTML** for a standalone app, or **Rails project** for editable source, the plan and a small Rails server. Neither download includes entries typed into the preview. Use the CSV or JSON controls to keep rows.

To run the extracted Rails project with Ruby 3.4, change into its folder and run the following commands.

```sh
bundle install
bundle exec puma -b tcp://127.0.0.1:3001
```

Open [the extracted app](http://127.0.0.1:3001). Edit `index.html` to change its interface or behavior. The generated app uses browser storage when available. The JSON spec contains the original request, which may be private.

## Find a walkthrough

- [Field log](#records)
- [Notes editor](#notes)
- [Focus timer](#timer)
- [Packing checklist](#tasks)
- [Tally by fives](#counter)
- [Rebuild a data entry form](#upload)
- [Compare two builds](#compare)
- [Follow an import](#orbit)
- [Dino speed curve](#dino)
- [Notion clipboard formats](#notion)
- [Aegis clock intervals](#aegis)
- [DX-Ball sound panning](#dx-ball)
- [CTF masked sums](#ctf)
- [TH04 ring angles](#th04)
- [Browser CSV export](#notes-web)
- [Electron CSV writer](#notes-electron)
- [A repeatable practice task](#environments)
- [Read an ELF header](#headers)

<a id="records"></a>

## Field log

Turn an observation into a searchable record. Use this pattern for a book collection, a gear inventory or a contact list.

> Build a searchable log called "Field notes" with fields for species, date, count and location.

1. Build the example, or replace the field names with your own.
2. Record two sightings in different places. Search for one location.
3. Edit the count on the matching row. Clear the search and export JSON.

**Expected result**

The search shows one sighting. The export contains both and preserves the updated count.

Entries store text. The export includes the full collection, even when a filter is active.

<a id="notes"></a>

## Notes editor

Recreate the single-document editor from the Orbit Notes sample.

> Rebuild the notes editor with autosave, word count and a copy button.

1. Build this example, or attach examples/orbit-notes/index.html with an empty brief.
2. Type “one two” without the quotation marks. Add a second space between the words.
3. Download the HTML, open it separately, type a new note and refresh with browser storage enabled.

**Expected result**

The word count stays at two while the character count changes from seven to eight. The downloaded app restores the new note when storage is available.

The preview uses temporary state. Downloads start empty. Browser settings can prevent storage or copying.

<a id="timer"></a>

## Focus timer

Test a long countdown quickly by changing its duration in the brief.

> Make a 25-minute focus timer with pause, reset and a dark theme.

1. Start the timer and pause it after the first change.
2. Wait two seconds and check that the remaining time stayed still. Reset it.
3. Choose Edit brief and replace 25-minute with 3-second. Run the new timer to the end.

**Expected result**

The original resets to 25:00. The short timer stops at 00:00.

An open page uses the elapsed clock time. Closing it stops the timer.

<a id="tasks"></a>

## Packing checklist

Check whether changing completion status also updates filtered views.

> Make a blue checklist called "Weekend packing".

1. Add Water and Map. Mark Water complete.
2. Choose Active, then Completed.
3. Uncheck Water in Completed and return to All.

**Expected result**

Active initially contains Map. Completed contains Water until you uncheck it. Both items remain in All.

This app stores one list per browser and title.

<a id="counter"></a>

## Tally by fives

Recover a counter’s initial value and step from a sequence of actions.

> Make a purple counter called "Trail tally" starting at 10. Count by 5.

1. Predict the display after two increments and one decrement.
2. Press +5 twice, then press −5.
3. Press Reset to check the starting value.

**Expected result**

The display goes from 10 to 15 to 20 and back to 15. Reset restores 10.

Reset restores the initial value in the brief.

<a id="upload"></a>

## Rebuild a data entry form

Recover field labels from a local file without copying its records.

1. Download sightings.csv from the guide and attach it in the builder. Leave the brief empty and press RAIL it.
2. Compare the input labels with the header row. Add a test observation and export it as CSV.
3. Repeat with a JSON array of objects, an HTML form or a standalone SQLite snapshot.

**Expected result**

The CSV produces four inputs. The example row stays out of the app. The export contains only the row you entered.

The builder reads up to 16 labels from one structure. SQLite uses the first ordinary table by name and skips its id column.

<a id="compare"></a>

## Compare two builds

See which file changed when a new release kept the same filenames.

1. Create a ZIP containing two text files. Open Inspector, choose New analysis and select the ZIP.
2. Edit one file and save a second ZIP with the same layout.
3. Choose Compare and select the second ZIP. Export the report as JSON.

**Expected result**

The edited path appears as changed. The other file counts as unchanged.

Comparison uses paths and file digests. It cannot tell why a developer made a change.

<a id="orbit"></a>

## Follow an import

Use Orbit Notes to find the code responsible for counting words.

1. Open the Inspector sample and select Modules.
2. Search for countWords. Read the matching file path.
3. Switch to Imports and find the reference to words.js.

**Expected result**

The module lib/words.js exports countWords. The import comes from editor.js.

The static graph follows selected imports. Browser behavior still needs a separate test.

<a id="dino"></a>

## Dino speed curve

Predict how quickly a runner speeds up from one update to the next.

1. Start at 6 and count updates with no collisions.
2. For each update, add 0.001 if the current speed is below 13.
3. Compare the speeds after 1,000 and 4,000 updates.

**Expected result**

The speed reaches 7.000 after 1,000 updates and 10.000 after 4,000.

This exercise isolates acceleration. Jump height and collisions use separate rules.

[Original REA walkthrough](https://rea.tools/examples/dino-lab/)

<a id="notion"></a>

## Notion clipboard formats

Follow one line of formatted text from a page to Electron’s clipboard writer.

1. Pick a short phrase and imagine it in bold.
2. Compare the plain text with the HTML that carries the formatting.
3. Follow the shared notion:clipboard:write message from the preload script to the main process in the case study.

**Expected result**

Both formats carry the same words. Only the HTML includes markup for bold text.

The preview shows the two representations. The linked study documents the desktop app’s message handling.

[Original REA walkthrough](https://rea.tools/showcase/notion/)

<a id="aegis"></a>

## Aegis clock intervals

Find the exact second when a 30-second clock interval rolls over.

1. Start the clock at zero and label the first interval 0.
2. Divide elapsed seconds by 30 and discard the fraction.
3. Compare the results at 29, 30 and 31 seconds.

**Expected result**

The interval changes from 0 to 1 at 30 seconds and stays at 1 through second 59.

The exercise uses elapsed time alone. It needs no account details or login codes.

[Original REA walkthrough](https://rea.tools/showcase/aegis/)

<a id="dx-ball"></a>

## DX-Ball sound panning

Turn a horizontal position into a left or right sound balance.

1. Start with the midpoint of a 640-unit span.
2. Multiply the position by 1.5625 and subtract 500 at the default scale.
3. Compare positions 160 and 480 on opposite sides of the midpoint.

**Expected result**

Position 320 gives zero pan. Positions 160 and 480 give −250 and +250.

These numbers describe the balance setting. The sound you hear also depends on the playback system.

[Original REA walkthrough](https://rea.tools/showcase/dx-ball/)

<a id="ctf"></a>

## CTF masked sums

See how a mask chooses which codes contribute to a sum.

1. Start with the two codes 3 and 4.
2. Select both positions and add their values.
3. Deselect the second position and compare the new total.

**Expected result**

Selecting both positions gives 7. Selecting only the first gives 3.

This small arithmetic puzzle illustrates one check from the challenge using invented numbers.

[Original REA walkthrough](https://rea.tools/showcase/ctf/)

<a id="th04"></a>

## TH04 ring angles

Rotate a ring of evenly spaced points without changing the gaps between them.

1. Treat one clockwise turn as 256 angle units.
2. Divide the turn into 16 equal gaps starting at zero.
3. Add 40 units to every angle and wrap values of 256 or more around to zero.

**Expected result**

The first two angles move from 0 and 16 to 40 and 56. The gap stays at 16 units.

This diagram covers direction only. Movement speed and timing are independent of the spacing.

[Original REA walkthrough](https://rea.tools/showcase/th04/)

<a id="notes-web"></a>

## Browser CSV export

Check whether a title containing a comma survives a CSV download as one field.

1. Try the exercise or drop notes-web.zip in the builder. Create two notes and give one the title “Rain, then sun”.
2. Export the records as CSV and open the download in a spreadsheet.
3. Compare the header and both titles with your original entries.

**Expected result**

The header reads id,title. The spreadsheet shows two data rows and keeps “Rain, then sun” in a single cell.

The REA example fetches notes.json before download. This local exercise checks the exported file.

[Original REA walkthrough](https://rea.tools/guides/browser/)

<a id="notes-electron"></a>

## Electron CSV writer

Trace the Export notes button through four source files to find the destination of notes.csv.

1. Extract notes-electron.zip and find the call to notes.exportCsv() in renderer.js.
2. Match the notes:export message in preload.js with its handler in main.js.
3. Read the destination in main.js and the column names in csv.js.

**Expected result**

The handler targets notes.csv in the user’s Downloads folder. The first row reads id,title.

Reading the example predicts the destination. Only a successful desktop export confirms a file was written there.

[Original REA walkthrough](https://rea.tools/first-investigation/)

<a id="environments"></a>

## A repeatable practice task

Design a practice task that rewards a specific change to a local record.

1. Start with two sample records named Draft and Review.
2. Rename Draft to Ready and read both records again.
3. Award one point only if Ready and Review are present and Draft is gone, then restore the starting pair.

**Expected result**

A correct rename earns one point. Creating a third record called Ready earns zero.

This is a manual check of the reward rule. The full REA guide uses a recording, AgentEnv and Docker.

[Original REA walkthrough](https://rea.tools/guides/rl-environments/)

<a id="headers"></a>

## Read an ELF header

Identify a program’s target processor from the first bytes of a file.

1. Download x86_64-header.elf and choose New analysis in Inspector. Look for the ELF signature 7F 45 4C 46 in a hex viewer.
2. Read the next two bytes. Values 02 and 01 indicate a 64-bit, little-endian file.
3. At byte offset 18, read 3E 00 in little-endian order and compare it with the reported machine number.

**Expected result**

The machine number is 62, which identifies x86_64.

The sample contains a synthetic 64-byte header with no program code. A header describes the file format and architecture. Understanding program behavior takes further analysis.

[Original REA walkthrough](https://rea.tools/guides/native/)

See [how REA works](rea.md), [how the builder works](builder.md) and [engine compatibility](compatibility.md).
