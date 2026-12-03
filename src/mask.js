import { findHidden, decodeGroup } from './unicode.js'
import { redactSecrets } from './secrets.js'
import { escape, clip } from './render.js'

// Removes hidden characters from one line. Each run of removed characters
// becomes one visible marker. With reveal, tag and selector payloads are
// decoded into the marker; by default they are dropped so the reader
// never gets the instruction.
function maskLine(line, reveal) {
  const { chars, groups } = findHidden(line)
  if (!groups.size) return { text: line, removed: 0 }

  const ruleAt = new Map()
  for (const [rule, indexes] of groups) for (const i of indexes) ruleAt.set(i, rule)

  let out = ''
  let removed = 0
  let i = 0
  while (i < chars.length) {
    const rule = ruleAt.get(i)
    if (!rule) {
      out += chars[i++]
      continue
    }
    const run = []
    while (i < chars.length && ruleAt.get(i) === rule) run.push(chars[i++].codePointAt(0))
    removed += run.length
    const decoded = reveal ? decodeGroup(rule, run) : null
    out += decoded
      ? `[blackwall: ${run.length} hidden chars said "${clip(escape(decoded), 200)}"]`
      : `[blackwall: removed ${run.length} hidden chars]`
  }
  return { text: out, removed }
}

export function maskText(text, { reveal = false } = {}) {
  const parts = text.replace(/^\u{feff}/u, '').split(/(\r\n|\r|\n)/)
  let removed = 0
  for (let i = 0; i < parts.length; i += 2) {
    const r = maskLine(parts[i], reveal)
    parts[i] = r.text
    removed += r.removed
  }
  const { text: out, count: redacted } = redactSecrets(parts.join(''))
  return { text: out, removed, redacted }
}
