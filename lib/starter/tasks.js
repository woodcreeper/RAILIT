const tasks = load([])
const input = el("input", "", { placeholder: "New task", ariaLabel: "New task" })
const filter = el("select", "", { ariaLabel: "Filter tasks" })
for (const name of ["All", "Active", "Completed"]) filter.append(el("option", name))
const list = el("section")
function render() {
  list.replaceChildren()
  for (const task of tasks) {
    if (filter.value !== "All" && task.done !== (filter.value === "Completed")) continue
    const box = el("input", "", { type: "checkbox", checked: task.done })
    box.onchange = () => { task.done = box.checked; save(tasks); render() }
    const label = el("label")
    label.append(box, el(task.done ? "s" : "span", " " + task.text))
    const item = el("article")
    item.append(label, action("Remove", () => { tasks.splice(tasks.indexOf(task), 1); save(tasks); render() }))
    list.append(item)
  }
  if (!list.childElementCount) list.append(el("p", "No tasks here.", { className: "hint" }))
}
function add() {
  if (!input.value.trim()) return input.focus()
  tasks.unshift({ text: input.value.trim(), done: false })
  filter.value = "All"
  input.value = ""
  save(tasks)
  render()
  input.focus()
}
input.onkeydown = event => { if (event.key === "Enter" && !event.isComposing) add() }
filter.onchange = render
app.append(row(input, action("Add", add, "primary"), filter), list)
render()
