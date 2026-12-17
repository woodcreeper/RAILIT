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
  if (event.key !== "/" || document.querySelector("dialog[open]") || event.target.matches("input")) return
  event.preventDefault()
  document.querySelector("input[type=search]")?.focus()
})
