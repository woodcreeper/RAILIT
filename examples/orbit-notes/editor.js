import { countWords } from "./lib/words.js"
import { write } from "./lib/clipboard.js"

export function update(note, status) {
  const words = countWords(note.value)
  status.value = words === 1 ? "1 word" : words + " words"
}

export async function copy(note, status) {
  try {
    await write(note.value)
    status.value = "Copied"
  } catch {
    status.value = "Clipboard unavailable"
  }
}
