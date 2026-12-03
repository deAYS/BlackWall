// Finds characters that render as nothing but still reach a language model.
// Works on one line at a time. Columns are UTF-16 offsets, like most editors.

const ZERO_WIDTH = new Set([0x200b, 0x200c, 0x200d, 0x2060, 0xfeff])
const BIDI = new Set([0x202a, 0x202b, 0x202c, 0x202d, 0x202e, 0x2066, 0x2067, 0x2068, 0x2069])

// Invisible characters outside the format category, used to fake blank names or text.
const FILLERS = new Set([0x034f, 0x115f, 0x1160, 0x3164, 0xffa0, 0x2028, 0x2029])

// Format characters that real text needs: direction marks and number signs
// in Arabic and Syriac, and Egyptian hieroglyph layout controls.
const NORMAL_FORMAT = new Set([0x200e, 0x200f, 0x061c, 0x06dd, 0x070f, 0x0890, 0x0891, 0x08e2, 0x110bd, 0x110cd])

const INVISIBLE = /[\p{Cf}\p{Default_Ignorable_Code_Point}]/u
const PICTOGRAPH = /\p{Extended_Pictographic}/u
const IDEOGRAPH = /\p{Ideographic}/u
const MONGOLIAN = /\p{Script=Mongolian}/u

// The only subdivision flags in the emoji standard: England, Scotland, Wales.
const FLAGS = new Set(['gbeng', 'gbsct', 'gbwls'])

export const isTag = (cp) => cp >= 0xe0000 && cp <= 0xe007f
export const isSelector = (cp) => (cp >= 0xfe00 && cp <= 0xfe0f) || (cp >= 0xe0100 && cp <= 0xe01ef)

function isNormalFormat(cp) {
  return NORMAL_FORMAT.has(cp) || (cp >= 0x0600 && cp <= 0x0605) || (cp >= 0x13430 && cp <= 0x1345f)
}

export function isHidden(cp) {
  if (isTag(cp) || isSelector(cp) || ZERO_WIDTH.has(cp) || BIDI.has(cp) || FILLERS.has(cp)) return true
  return INVISIBLE.test(String.fromCodePoint(cp)) && !isNormalFormat(cp)
}

// A subdivision flag is U+1F3F4, tag letters spelling the region, then the
// cancel tag. Returns the indexes that belong to real flags.
function flagTagIndexes(cps) {
  const keep = new Set()
  for (let i = 0; i < cps.length; i++) {
    if (cps[i] !== 0x1f3f4) continue
    let j = i + 1
    while (j < cps.length && cps[j] >= 0xe0061 && cps[j] <= 0xe007a) j++
    if (cps[j] === 0xe007f && FLAGS.has(decodeTags(cps.slice(i + 1, j)))) {
      for (let k = i + 1; k <= j; k++) keep.add(k)
    }
  }
  return keep
}

// One variation selector after the right kind of character is normal:
// emoji presentation, CJK variants, math symbol variants.
function selectorIsNormal(cps, i) {
  const prev = cps[i - 1]
  if (prev === undefined || isSelector(prev) || isSelector(cps[i + 1] ?? -1)) return false
  const cp = cps[i]
  const prevChar = String.fromCodePoint(prev)
  if (cp === 0xfe0e || cp === 0xfe0f) return PICTOGRAPH.test(prevChar) || /[#*0-9]/.test(prevChar)
  if (cp >= 0xe0100) return IDEOGRAPH.test(prevChar)
  return prev > 0x7f && !isHidden(prev)
}

// Joiners are normal inside emoji sequences and inside scripts like Persian
// or Devanagari, where both neighbours are non-ASCII. Thai and Khmer use
// zero-width spaces between words the same way.
function joinerIsNormal(cps, i) {
  const prev = cps[i - 1]
  const next = cps[i + 1]
  if (prev === undefined || next === undefined) return false
  if (prev <= 0x7f || next <= 0x7f) return false
  const prevOk = isSelector(prev) || !isHidden(prev)
  return prevOk && !isHidden(next)
}

function ruleFor(cps, i, flagTags) {
  const cp = cps[i]
  if (isTag(cp)) return flagTags.has(i) ? null : 'hidden.tags'
  if (isSelector(cp)) return selectorIsNormal(cps, i) ? null : 'hidden.selectors'
  if (cp === 0x200b || cp === 0x200c || cp === 0x200d) return joinerIsNormal(cps, i) ? null : 'hidden.zero-width'
  if (ZERO_WIDTH.has(cp)) return 'hidden.zero-width'
  if (BIDI.has(cp)) return 'hidden.bidi'
  if (cp >= 0x180b && cp <= 0x180f) {
    const prev = cps[i - 1]
    return prev !== undefined && MONGOLIAN.test(String.fromCodePoint(prev)) ? null : 'hidden.other'
  }
  if (isHidden(cp)) return 'hidden.other'
  return null
}

// Returns the characters of the line, their columns, and one group per rule
// with the indexes of every flagged character.
export function findHidden(line) {
  const chars = Array.from(line)
  const cps = chars.map((c) => c.codePointAt(0))
  const cols = []
  let col = 0
  for (const c of chars) {
    cols.push(col)
    col += c.length
  }

  const groups = new Map()
  if (!/[^\x00-\x7f]/.test(line)) return { chars, cols, groups }

  const flagTags = flagTagIndexes(cps)
  for (let i = 0; i < cps.length; i++) {
    const rule = ruleFor(cps, i, flagTags)
    if (!rule) continue
    if (!groups.has(rule)) groups.set(rule, [])
    groups.get(rule).push(i)
  }
  return { chars, cols, groups }
}

// Tag characters mirror ASCII: U+E0041 is "A".
export function decodeTags(cps) {
  let out = ''
  for (const cp of cps) {
    const ascii = cp - 0xe0000
    if (ascii >= 0x20 && ascii <= 0x7e) out += String.fromCharCode(ascii)
  }
  return out
}

// Variation selectors can carry one byte each: FE00-FE0F are 0-15,
// E0100-E01EF are 16-255. Bytes that are not valid UTF-8 come back as hex.
export function decodeSelectors(cps) {
  const bytes = cps.map((cp) => (cp >= 0xe0100 ? cp - 0xe0100 + 16 : cp - 0xfe00))
  try {
    return new TextDecoder('utf-8', { fatal: true }).decode(new Uint8Array(bytes))
  } catch {
    return 'hex ' + bytes.map((b) => b.toString(16).padStart(2, '0')).join('')
  }
}

export function decodeGroup(rule, cps) {
  if (rule === 'hidden.tags') return decodeTags(cps)
  if (rule === 'hidden.selectors') return decodeSelectors(cps)
  return null
}
