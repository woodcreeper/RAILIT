const entries = load([])
let editing = null
const fields = el("section", "", { className: "fields" })
const inputs = plan.fields.map(name => {
  const label = el("label", name)
  const input = el("input")
  label.append(input)
  fields.append(label)
  return input
})
const search = el("input", "", { type: "search", placeholder: "Search entries", ariaLabel: "Search entries" })
const list = el("section")
function edit(entry) {
  editing = entry
  inputs.forEach((input, i) => { input.value = entry?.[i] || "" })
  submit.textContent = editing ? "Save changes" : "Add entry"
  cancel.hidden = !editing
  inputs[0].focus()
}
const submit = action("Add entry", () => {
  const values = inputs.map(input => input.value.trim())
  if (!values.some(Boolean)) return inputs[0].focus()
  if (editing) entries[entries.indexOf(editing)] = values
  else entries.push(values)
  search.value = ""
  save(entries)
  edit(null)
  render()
}, "primary")
fields.onkeydown = event => { if (event.key === "Enter" && !event.isComposing) submit.click() }
const cancel = action("Cancel", () => edit(null))
cancel.hidden = true
function render() {
  list.replaceChildren()
  for (const entry of entries) {
    if (!entry.join(" ").toLowerCase().includes(search.value.toLowerCase())) continue
    const item = el("article")
    const text = el("div")
    entry.forEach((value, i) => {
      if (value) text.append(el("p", plan.fields[i] + " · " + value))
    })
    item.append(text, action("Edit", () => edit(entry)), action("Delete", () => {
      if (entry === editing) edit(null)
      entries.splice(entries.indexOf(entry), 1)
      save(entries)
      render()
    }))
    list.append(item)
  }
  if (!list.childElementCount) list.append(el("p", entries.length ? "No matching entries." : "Add your first entry above.", { className: "hint" }))
}
function csv(value) {
  if (/^[\t\r\n]|^\s*[=+\-@]/.test(value)) value = "'" + value
  return /[",\r\n]/.test(value) ? '"' + value.replaceAll('"', '""') + '"' : value
}
function download(format) {
  const content = format === "csv"
    ? [plan.fields, ...entries].map(entry => entry.map(csv).join(",")).join("\r\n") + "\r\n"
    : JSON.stringify(entries.map(entry => Object.fromEntries(plan.fields.map((name, i) => [name, entry[i]]))), null, 2)
  const blob = new Blob([content], { type: format === "csv" ? "text/csv" : "application/json" })
  const link = el("a", "", { href: URL.createObjectURL(blob), download: (plan.lesson || plan.fields.join(",") === "id,title" ? "notes" : "entries") + "." + format })
  link.click()
  setTimeout(() => URL.revokeObjectURL(link.href), 5000)
}
search.oninput = render
app.append(fields, row(submit, cancel), row(search, action("CSV ↓", () => download("csv")), action("JSON ↓", () => download("json"))), list)
render()
