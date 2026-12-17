export function load() {
  return localStorage.getItem("orbit.note") || ""
}

export function save(text) {
  localStorage.setItem("orbit.note", text)
}
