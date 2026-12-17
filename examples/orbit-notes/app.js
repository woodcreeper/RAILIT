import { load, save } from "./storage.js"
import { copy, update } from "./editor.js"

const note = document.querySelector("textarea")
const status = document.querySelector("output")
note.value = load()
update(note, status)

note.addEventListener("input", () => {
  save(note.value)
  update(note, status)
})

document.querySelector("button").addEventListener("click", () => copy(note, status))
