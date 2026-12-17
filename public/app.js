document.querySelectorAll("[data-open]").forEach(button => {
  button.onclick = () => document.getElementById(button.dataset.open).showModal()
})
document.querySelectorAll("[data-copy]").forEach(button => {
  button.onclick = async () => {
    try {
      await navigator.clipboard.writeText(button.dataset.copy)
      button.classList.add("copied")
      setTimeout(() => button.classList.remove("copied"), 1200)
    } catch {
      window.prompt("Copy SHA-256", button.dataset.copy)
    }
  }
})
document.addEventListener("keydown", event => {
  if (event.key !== "/" || document.querySelector("dialog[open]") || event.target.matches("input, textarea") || !document.querySelector("input[type=search]")) return
  event.preventDefault()
  document.querySelector("input[type=search]")?.focus()
})

const composer = document.getElementById("composer")
if (composer) {
  const field = composer.elements.goal
  const input = composer.elements.file
  const filename = document.getElementById("filename")
  const remove = document.getElementById("remove")
  const originalLabel = filename.textContent
  input.onchange = () => {
    const file = input.files[0]
    filename.textContent = file?.name || originalLabel
    remove.hidden = !file
  }
  remove.onclick = () => { input.value = ""; input.onchange(); input.focus() }
  document.querySelectorAll("[data-prompt]").forEach(link => {
    link.onclick = event => {
      if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return
      event.preventDefault()
      field.value = link.dataset.prompt
      field.focus()
    }
  })
  composer.ondragover = event => {
    if (!event.dataTransfer.types.includes("Files")) return
    event.preventDefault()
    composer.classList.add("dropping")
  }
  composer.ondragleave = event => {
    if (!composer.contains(event.relatedTarget)) composer.classList.remove("dropping")
  }
  composer.ondrop = event => {
    composer.classList.remove("dropping")
    if (!event.dataTransfer.files.length) return
    event.preventDefault()
    if (event.dataTransfer.files.length !== 1) {
      filename.textContent = "Drop one file at a time"
      input.value = ""
      remove.hidden = false
      return
    }
    input.files = event.dataTransfer.files
    input.onchange()
  }
  const submit = composer.querySelector("[type=submit]")
  const label = submit.querySelector("span")
  const caption = label.textContent
  composer.onsubmit = () => {
    submit.disabled = true
    label.textContent = "Building…"
  }
  window.addEventListener("pageshow", () => { submit.disabled = false; label.textContent = caption; input.onchange() })
}

const search = document.getElementById("find-lesson")
if (search) {
  const lessons = Array.from(document.querySelectorAll("details"))
  search.oninput = () => {
    for (const lesson of lessons) lesson.hidden = !lesson.textContent.toLowerCase().includes(search.value.trim().toLowerCase())
    document.getElementById("no-match").hidden = lessons.some(item => !item.hidden)
  }
  const selected = lessons.find(item => "#" + item.id === location.hash)
  if (selected) selected.open = true
}
