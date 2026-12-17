let remaining = plan.seconds * 1000
let deadline, tick
const display = el("output", "", { className: "metric" })
const toggle = action("Start", () => {
  if (tick) { update(); pause(); return }
  if (!remaining) remaining = plan.seconds * 1000
  deadline = Date.now() + remaining
  tick = setInterval(update, 200)
  toggle.textContent = "Pause"
  statusLine.textContent = ""
  update()
}, "primary")
function pause() {
  clearInterval(tick)
  tick = null
  toggle.textContent = remaining && remaining < plan.seconds * 1000 ? "Resume" : "Start"
}
function update() {
  if (tick) remaining = Math.max(0, deadline - Date.now())
  const seconds = Math.ceil(remaining / 1000)
  display.textContent = [Math.floor(seconds / 60), seconds % 60].map(n => String(n).padStart(2, "0")).join(":")
  if (!remaining) { pause(); statusLine.textContent = "Time’s up!" }
}
const controls = row(toggle, action("Reset", () => {
  remaining = plan.seconds * 1000
  pause()
  statusLine.textContent = ""
  update()
}))
controls.style.justifyContent = "center"
app.append(display, controls)
update()
