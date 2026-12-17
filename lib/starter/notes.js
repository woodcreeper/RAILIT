const editor = el("textarea", "", { value: load(""), placeholder: "Start writing…", rows: 10, ariaLabel: "Note" })
const count = el("span", "", { className: "hint" })
function update() {
  const text = editor.value
  const words = (text.match(/\S+/gu) || []).length
  count.textContent = words + (words === 1 ? " word · " : " words · ") + Array.from(text).length + " characters"
}
editor.oninput = () => { save(editor.value); update() }
const copy = action("Copy text", async () => {
  try { await navigator.clipboard.writeText(editor.value); statusLine.textContent = "Copied" }
  catch { editor.select(); statusLine.textContent = "Text selected. Use your keyboard to copy." }
}, "primary")
update()
app.append(editor, row(copy, count))
