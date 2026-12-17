const { test } = require("node:test")
const assert = require("node:assert/strict")
const { readFileSync } = require("node:fs")
const { join } = require("node:path")
const { runInNewContext } = require("node:vm")

const source = file => readFileSync(join(__dirname, "../lib/starter", file), "utf8")
const template = source("index.html").match(/<script>([\s\S]*?)<\/script>/)[1]

function element(tag) {
  return {
    tag, children: [], value: "", style: {}, focus() {},
    append(...nodes) {
      if (tag === "select" && !this.children.length) this.value = nodes[0].textContent
      this.children.push(...nodes)
    },
    replaceChildren() { this.children = [] },
    get childElementCount() { return this.children.length },
    click() { return this.onclick?.() }
  }
}

// Run only the checked-in starter code with test data, a memory store and a manual clock.
function starter(kind, options = {}, store = new Map()) {
  const app = element("main"), downloads = []
  const script = template.replace("/* PLAN */", () => JSON.stringify({ kind, title: "Test", ...options }))
    .replace("/* BEHAVIOR */", () => source(kind + ".js"))
  let now = 0, tick
  runInNewContext(script, {
    document: { createElement: element, getElementById: () => app,
      documentElement: { classList: { toggle() {} }, style: { setProperty() {} } } },
    localStorage: { getItem: key => store.get(key) ?? null, setItem: (k, v) => store.set(k, v) },
    Blob, URL: { createObjectURL: blob => downloads.push(blob) }, setTimeout() {},
    Date: { now: () => now }, setInterval(fn) { tick = fn; return 1 }, clearInterval() { tick = null }
  })
  const walk = node => [node, ...node.children.flatMap(walk)]
  const all = tag => walk(app).filter(node => node.tag === tag)
  return {
    all, store, downloads, one: tag => all(tag)[0],
    click: label => all("button").find(button => button.textContent === label && !button.hidden).click(),
    advance(ms) { now += ms; tick?.() }
  }
}

test("records support add, edit, search, delete and reload", () => {
  const options = { fields: ["Name", "Place"] }
  const { all, click, store } = starter("records", options)
  const [name, place, search] = all("input")
  click("Add entry")
  assert.equal(all("article").length, 0)
  name.value = " Wren "
  place.value = "Dunes"
  click("Add entry")
  name.value = "Ibis"
  click("Add entry")
  assert.equal(all("article").length, 2)
  search.value = "dUnEs"
  search.oninput()
  assert.equal(all("article").length, 1)
  click("Edit")
  assert.equal(name.value, "Wren")
  name.value = "Owl"
  click("Save changes")
  assert.equal(search.value, "")
  assert.equal(all("article").length, 2)
  assert.equal(all("p")[0].textContent, "Name · Owl")
  click("Delete")
  const saved = starter("records", options, store)
  assert.equal(saved.all("article").length, 1)
  assert.equal(saved.one("p").textContent, "Name · Ibis")
})

test("CSV escapes quotes, commas and formulas while JSON keeps original text", async () => {
  const { all, click, downloads } = starter("records", { fields: ["Name", "Value"] })
  const [name, value] = all("input")
  name.value = 'Doe, "Jo"'
  value.value = "=1+2"
  click("Add entry")
  click("CSV ↓")
  click("JSON ↓")
  assert.equal(await downloads[0].text(), `Name,Value\r\n"Doe, ""Jo""",'=1+2\r\n`)
  assert.deepEqual(JSON.parse(await downloads[1].text()), [{ Name: 'Doe, "Jo"', Value: "=1+2" }])
})

test("notes count Unicode characters and words, then reload the saved note", () => {
  const { one, store } = starter("notes")
  const editor = one("textarea")
  editor.value = "A  🐦\nB"
  editor.oninput()
  assert.equal(one("span").textContent, "3 words · 6 characters")
  assert.equal(starter("notes", {}, store).one("textarea").value, editor.value)
})

test("timer pauses, resumes, expires and resets using elapsed time", () => {
  const { one, click, advance } = starter("timer", { seconds: 65 })
  click("Start")
  advance(6200)
  click("Pause")
  advance(90000)
  assert.equal(one("output").textContent, "00:59")
  click("Resume")
  advance(58800)
  assert.equal(one("output").textContent, "00:00")
  assert.equal(one("p").textContent, "Time’s up!")
  click("Reset")
  assert.equal(one("output").textContent, "01:05")
})

test("tasks can be completed, filtered by status and removed", () => {
  const { one, all, click } = starter("tasks")
  one("input").value = "Check counts"
  click("Add")
  const box = all("input")[1], filter = one("select")
  box.checked = true
  box.onchange()
  filter.value = "Active"
  filter.onchange()
  assert.equal(all("article").length, 0)
  filter.value = "Completed"
  filter.onchange()
  assert.equal(one("s").textContent.trim(), "Check counts")
  click("Remove")
  assert.equal(all("article").length, 0)
})

test("counter uses the configured start and step and preserves progress", () => {
  const options = { start: 9, step: 4 }
  const { one, click, store } = starter("counter", options)
  click("−4")
  assert.equal(Number(one("output").textContent), 5)
  click("+4")
  click("+4")
  assert.equal(Number(starter("counter", options, store).one("output").textContent), 13)
  click("Reset")
  assert.equal(Number(one("output").textContent), 9)
})
