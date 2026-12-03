import { execFileSync } from 'node:child_process'
import fs from 'node:fs'
import path from 'node:path'
import { findHidden, decodeGroup } from './unicode.js'
import { findSecrets, preview } from './secrets.js'
import { findInjections, findCommentOrders } from './inject.js'

const MAX_FILE = 2 * 1024 * 1024
const PROSE = /\.(md|markdown|mdx|txt|rst|adoc|html?)$/i

// Files written for agents. Findings here matter most, so they sort first.
const AGENT_FILE = /(agents?\.md|rules|instructions|prompt|\.mdc$|mcp)/i

const MESSAGES = {
  'hidden.tags': 'invisible tag characters spell out hidden text',
  'hidden.selectors': 'variation selectors carry hidden bytes',
  'hidden.zero-width': 'zero-width characters inside text',
  'hidden.bidi': 'bidi controls change the order code is displayed in',
  'hidden.other': 'invisible formatting characters',
}

function listGitFiles(root) {
  const out = execFileSync('git', ['-C', root, 'ls-files', '-z', '-co', '--exclude-standard'], {
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'ignore'],
    maxBuffer: 256 * 1024 * 1024,
  })
  return out.split('\0').filter(Boolean)
}

function walk(root, skip) {
  const files = []
  const stack = ['']
  while (stack.length) {
    const dir = stack.pop()
    let entries
    try {
      entries = fs.readdirSync(path.join(root, dir), { withFileTypes: true })
    } catch {
      continue
    }
    for (const e of entries) {
      const rel = dir ? `${dir}/${e.name}` : e.name
      if (e.isSymbolicLink()) continue
      if (e.isDirectory() && !skip.has(e.name)) stack.push(rel)
      else if (e.isFile()) files.push(rel)
    }
  }
  return files.sort()
}

export function listFiles(root, { all = false } = {}) {
  if (!all) {
    try {
      return listGitFiles(root)
    } catch {
      return walk(root, new Set(['.git', 'node_modules']))
    }
  }
  return walk(root, new Set(['.git']))
}

// Returns the text of a file, or null for binaries. Handles UTF-8 and UTF-16 byte order marks.
export function readText(buf) {
  if (buf[0] === 0xff && buf[1] === 0xfe) return new TextDecoder('utf-16le').decode(buf.subarray(2))
  if (buf[0] === 0xfe && buf[1] === 0xff) return new TextDecoder('utf-16be').decode(buf.subarray(2))
  if (buf[0] === 0xef && buf[1] === 0xbb && buf[2] === 0xbf) buf = buf.subarray(3)
  if (buf.subarray(0, 8192).includes(0)) return null
  return new TextDecoder('utf-8').decode(buf)
}

function hiddenSeverity(rule, count, file) {
  if (rule === 'hidden.tags' || rule === 'hidden.selectors') return 'high'
  if (rule === 'hidden.zero-width') return count >= 3 ? 'high' : 'warn'
  if (rule === 'hidden.bidi') return PROSE.test(file) ? 'warn' : 'high'
  return 'warn'
}

// Turns string offsets into line and column. Offsets must come in increasing
// order, so the text is read once no matter how many findings there are.
function lineCounter(text) {
  const breaks = /\r\n|\r|\n/g
  let line = 1
  let lineStart = 0
  return (index) => {
    breaks.lastIndex = lineStart
    let m
    while ((m = breaks.exec(text)) && m.index < index) {
      line++
      lineStart = m.index + m[0].length
      breaks.lastIndex = lineStart
    }
    return { line, col: index - lineStart + 1 }
  }
}

export function scanText(text, file) {
  const findings = []
  const lines = text.split(/\r\n|\r|\n/)

  lines.forEach((lineText, n) => {
    const line = n + 1
    const { chars, cols, groups } = findHidden(lineText)
    for (const [rule, indexes] of groups) {
      const cps = indexes.map((i) => chars[i].codePointAt(0))
      findings.push({
        rule,
        severity: hiddenSeverity(rule, indexes.length, file),
        file,
        line,
        col: cols[indexes[0]] + 1,
        count: indexes.length,
        message: `${indexes.length} ${MESSAGES[rule]}`,
        payload: decodeGroup(rule, cps),
        excerpt: rule === 'hidden.bidi' ? lineText : undefined,
      })
    }

    for (const s of findSecrets(lineText)) {
      findings.push({ rule: s.rule, severity: 'high', file, line, col: s.index + 1, message: `${s.name} ${preview(s.value, s.rule)}` })
    }
    for (const j of findInjections(lineText)) {
      findings.push({ rule: j.rule, severity: 'warn', file, line, col: j.index + 1, message: j.message, excerpt: j.text })
    }
  })

  if (text.includes('<!--')) {
    const lineOf = lineCounter(text)
    for (const c of findCommentOrders(text)) {
      const { line, col } = lineOf(c.index)
      findings.push({ rule: c.rule, severity: 'warn', file, line, col, message: c.message, excerpt: c.text })
    }
  }
  return findings
}

function isIgnored(file, ignore) {
  return ignore.some((p) => file === p || file.startsWith(p.endsWith('/') ? p : p + '/'))
}

export function scan(root, { all = false, ignore = [] } = {}) {
  const findings = []
  let scanned = 0
  const ignorePaths = ignore.map((p) => p.replaceAll('\\', '/').replace(/^\.\//, ''))

  for (const file of listFiles(root, { all })) {
    if (isIgnored(file, ignorePaths)) continue
    const full = path.join(root, file)
    // Files that vanish or are locked while the scan runs are skipped.
    let text
    try {
      const stat = fs.lstatSync(full)
      if (!stat.isFile() || stat.size > MAX_FILE) continue
      text = readText(fs.readFileSync(full))
    } catch {
      continue
    }
    if (text === null) continue
    scanned++
    findings.push(...scanText(text, file))
  }

  const rank = (f) => (f.severity === 'high' ? 0 : 2) + (AGENT_FILE.test(f.file) ? 0 : 1)
  findings.sort((a, b) => rank(a) - rank(b))
  return { root, scanned, findings }
}
