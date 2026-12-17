let value = load(plan.start)
const number = el("output", value, { className: "metric" })
function change(next) {
  value = next
  number.textContent = value
  save(value)
}
const controls = row(
  action("−" + plan.step, () => change(value - plan.step)),
  action("+" + plan.step, () => change(value + plan.step), "primary"),
  action("Reset", () => change(plan.start))
)
controls.style.justifyContent = "center"
app.append(number, controls)
