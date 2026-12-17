;(() => {
  const hint = text => el("p", text, { className: "hint" })
  const result = el("output", "", { className: "metric" })
  const detail = hint("")

  function slider(label, max, initial, examples, update) {
    const input = el("input", "", { type: "range", min: 0, max, value: initial })
    const caption = el("label")
    const controls = el("div", "", { className: "row" })
    const refresh = () => {
      const value = input.valueAsNumber
      caption.textContent = label + " · " + value.toLocaleString("en-US")
      update(value)
    }
    input.id = "value"
    caption.htmlFor = input.id
    input.addEventListener("input", refresh)
    for (const value of examples) {
      controls.append(action(value.toLocaleString("en-US"), () => {
        input.value = value
        refresh()
      }))
    }
    app.append(caption, input, controls, result, detail)
    refresh()
  }

  switch (plan.lesson) {
    case "dino":
      app.append(hint("Choose an update count. Each step adds 0.001 while the speed is below 13."))
      slider("Updates", 10000, 0, [0, 1000, 4000, 10000], count => {
        let speed = 6
        for (let i = 0; i < count && speed < 13; i++) speed += 0.001
        result.textContent = speed.toFixed(3)
        detail.textContent = speed >= 13
          ? "The final step can pass 13 because the check happens before addition."
          : "Speed gained since the start = " + (speed - 6).toFixed(3)
      })
      break
    case "notion": {
      const input = el("input", "", { id: "phrase", value: "Summer plans", maxLength: 160 })
      const plain = el("p")
      const markup = el("code")
      const preview = el("strong")
      function refresh() {
        const text = input.value
        plain.textContent = preview.textContent = text
        const escaped = text.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;")
        markup.textContent = "<strong>" + escaped + "</strong>"
      }
      input.addEventListener("input", refresh)
      app.append(el("label", "Type a short phrase", { htmlFor: input.id }), input,
        hint("Plain text"), plain, hint("HTML"), markup, hint("Formatted preview"), preview,
        hint("Try A & B to see how HTML represents the ampersand. Your clipboard stays unchanged."))
      refresh()
      break
    }
    case "aegis":
      app.append(hint("Compare seconds 29, 30 and 31. Each interval lasts 30 seconds."))
      slider("Elapsed seconds", 180, 0, [0, 29, 30, 31, 60], seconds => {
        const block = Math.floor(seconds / 30)
        result.textContent = "Interval " + block
        detail.textContent = "Seconds " + block * 30 + "–" + (block * 30 + 29) + " · Next change in " + (30 - seconds % 30) + " s"
      })
      break
    case "dx-ball":
      app.append(hint("Move the sound source from left to right. Zero means centered."))
      slider("Horizontal position", 640, 320, [160, 320, 480], x => {
        const pan = Math.trunc(x * 1.5625 - 500)
        result.textContent = (pan > 0 ? "+" : "") + pan
        detail.textContent = x + " × 1.5625 − 500, truncated toward zero · " + (pan < 0 ? "Left" : pan > 0 ? "Right" : "Center")
      })
      break
    case "ctf": {
      const controls = el("div", "", { className: "row" })
      const values = [3, 4]
      const toggles = values.map(value => {
        const button = action("Include " + value, () => {
          button.setAttribute("aria-pressed", button.getAttribute("aria-pressed") !== "true")
          refresh()
        })
        button.setAttribute("aria-pressed", "true")
        controls.append(button)
        return button
      })
      function refresh() {
        const selected = values.filter((value, i) => {
          const included = toggles[i].getAttribute("aria-pressed") === "true"
          toggles[i].textContent = value + (included ? " included" : " skipped")
          return included
        })
        result.textContent = selected.reduce((sum, value) => sum + value, 0)
        detail.textContent = selected.length ? "Included values · " + selected.join(" + ") : "Both positions skipped"
      }
      app.append(hint("Toggle each position. Only included numbers count toward the sum."), controls, result, detail)
      refresh()
      break
    }
    case "th04": {
      const ring = el("canvas", "", { width: 400, height: 400 })
      ring.style.cssText = "display:block;width:min(100%,12rem);margin:1rem auto"
      ring.setAttribute("aria-hidden", "true")
      const ctx = ring.getContext("2d")
      app.append(hint("Rotate 16 points around a 256-unit turn. The larger dot marks the first point."), ring)
      slider("Rotation", 255, 0, [0, 40, 128, 240], rotation => {
        ctx.clearRect(0, 0, 400, 400)
        ctx.fillStyle = getComputedStyle(app).color
        for (let i = 0; i < 16; i++) {
          const angle = (rotation + i * 16) / 256 * Math.PI * 2
          ctx.beginPath()
          ctx.arc(200 + Math.cos(angle) * 170, 200 + Math.sin(angle) * 170, i === 0 ? 21 : 10, 0, Math.PI * 2)
          ctx.fill()
        }
        result.textContent = rotation + " → " + (rotation + 16) % 256
        detail.textContent = "First two angles · Gap = 256 ÷ 16 = 16 units"
      })
      break
    }
  }
})()
