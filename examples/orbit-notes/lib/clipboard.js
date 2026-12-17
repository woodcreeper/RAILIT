export async function write(text) {
  await navigator.clipboard.writeText(text)
}
