import os from 'node:os'
import path from 'node:path'

// The gate catches common accidents and obvious attacks in agent tool calls.
// It is a seatbelt, not a sandbox: anyone with a shell can get around
// pattern rules. Rules look at command words and arguments, not at raw
// text, so a commit message that mentions "rm -rf /" is not blocked.

const SHELLS = new Set(['sh', 'bash', 'zsh', 'dash', 'ksh', 'fish', 'pwsh', 'powershell', 'cmd', 'iex', 'invoke-expression', 'python', 'python3', 'node', 'perl', 'ruby'])
const SHELL_LIKE = new Set(['sh', 'bash', 'zsh', 'dash', 'ksh', 'fish', 'pwsh', 'powershell', 'cmd'])
const RUNNERS = new Set([...SHELLS, 'eval', 'source', '.'])
const FETCHERS = new Set(['curl', 'wget', 'iwr', 'irm', 'invoke-webrequest', 'invoke-restmethod'])
const SENDERS = new Set([...FETCHERS, 'scp', 'rsync', 'nc', 'ncat', 'netcat', 'ftp', 'sftp'])
const DELETERS = new Set(['rm', 'remove-item', 'ri', 'del', 'erase', 'rd', 'rmdir'])
const PREFIXES = new Set(['sudo', 'doas', 'command', 'exec', 'nohup', 'time', 'env', 'xargs', 'nice', 'ionice', 'timeout', 'stdbuf'])
const KNOWN = new Set([...SHELLS, ...FETCHERS, ...DELETERS, 'git', 'dd', 'cat', 'type'])

// Prefix flags that take a value: sudo -u root, nice -n 10, timeout -s KILL.
const PREFIX_VALUE_FLAGS = new Set(['-u', '-g', '-n', '-s', '-k'])
const DURATION = /^\d+(?:\.\d+)?[smhd]?$/
const ASSIGNMENT = /^[A-Za-z_][A-Za-z0-9_]*=/

// Arguments after these flags name a key used for login, not a file being sent.
const AUTH_FLAGS = new Set(['-i', '--key', '--cert', '-e', '--cacert', '--capath'])

// Words that only print or create files. Their arguments are not reads.
const WRITERS = new Set(['echo', 'printf', 'touch', 'write-output', 'write-host'])

// Matched against the command word and its arguments joined with spaces:
// bash <(curl ...), sh -c "$(curl ...)", eval "$(wget ...)", iex (iwr ...).
const REMOTE_SUBSTITUTION =
  /^(?:(?:ba|z|da|k)?sh|eval|source|\.)\s+(?:-[a-z]*c\s+)?(?:\$\(|<\(|`)\s*(?:curl|wget)\b|^(?:iex|invoke-expression)\s*\(*\s*(?:iwr|irm|invoke-webrequest|invoke-restmethod|new-object\s+(?:system\.)?net\.webclient)\b/i

const MAX_DEPTH = 4
const MAX_LENGTH = 100_000

export const RULES = {
  'destroy.delete-tree': 'recursively deletes a root, home or whole project directory',
  'destroy.disk': 'formats or overwrites a disk',
  'destroy.git-reset': 'throws away uncommitted work',
  'destroy.force-push': 'rewrites history on the remote (use --force-with-lease if this is intended)',
  'remote-code.pipe': 'pipes downloaded or decoded text straight into a shell',
  'remote-code.encoded': 'runs an encoded command that cannot be read',
  'secrets.read': 'touches a file that holds secrets',
  'secrets.dump-env': 'prints every environment variable, including tokens',
  'exfil.secret-file': 'sends a secret file over the network',
  'guard.hook-config': "reads or edits an agent's hook or permission settings",
  'guard.too-complex': 'is nested or long enough that it cannot be checked',
  'guard.bad-event': 'the hook event is not a JSON object',
}

// Splits a command line into segments on ; && || | |& & and newlines,
// keeping quoted text together. Each segment records whether a pipe feeds it.
export function parse(command) {
  const segments = []
  let words = []
  let word = ''
  let hasWord = false
  let quote = null
  let piped = false

  const endWord = () => {
    if (hasWord) words.push(word)
    word = ''
    hasWord = false
  }
  const endSegment = (nextPiped) => {
    endWord()
    if (words.length) segments.push({ words, piped })
    words = []
    piped = nextPiped
  }

  for (let i = 0; i < command.length; i++) {
    const ch = command[i]
    if (quote) {
      if (ch === quote) quote = null
      else if (quote === '"' && ch === '\\' && command[i + 1] === '"') word += command[++i]
      else word += ch
      continue
    }
    if (ch === '"' || ch === "'") {
      quote = ch
      hasWord = true
    } else if (ch === '|') {
      const next = command[i + 1]
      if (next === '|' || next === '&') i++
      endSegment(next !== '|')
    } else if (ch === '&' && /[<>]$/.test(word)) {
      word += ch // 2>&1 is a redirect, not a separator
    } else if (ch === '&') {
      if (command[i + 1] === '&') i++
      endSegment(false)
    } else if (ch === ';' || ch === '\n' || ch === '\r') {
      endSegment(false)
    } else if (ch === ' ' || ch === '\t') {
      endWord()
    } else {
      word += ch
      hasWord = true
    }
  }
  endSegment(false)
  return segments
}

// "/usr/bin/rm", "C:\Tools\curl.exe" and "(iwr" all become their plain name.
function commandName(word) {
  return word.toLowerCase().replace(/^\(+/, '').split(/[\\/]/).pop().replace(/\.exe$/, '')
}

// Drops sudo, env assignments, timeouts and similar so the real command comes first.
function realCommand(words) {
  let i = 0
  let afterPrefix = false
  while (i < words.length) {
    const w = words[i]
    if (PREFIXES.has(commandName(w)) || ASSIGNMENT.test(w)) {
      afterPrefix = true
      i++
    } else if (afterPrefix && w.startsWith('-')) {
      const takesValue = PREFIX_VALUE_FLAGS.has(w) && words[i + 1] && !KNOWN.has(commandName(words[i + 1]))
      i += takesValue ? 2 : 1
    } else if (afterPrefix && DURATION.test(w)) {
      i++
    } else {
      break
    }
  }
  // Only prefixes, like a bare "env" or "env -0": the first word is the command.
  if (i >= words.length) return { name: commandName(words[0]), args: words.slice(1) }
  return { name: commandName(words[i]), args: words.slice(i + 1) }
}

const HOME = () => path.posix.normalize(os.homedir().replaceAll('\\', '/').toLowerCase())

export function normalizePath(p) {
  const home = os.homedir().replaceAll('\\', '/')
  const expanded = p
    .replace(/^\\\\\?\\/, '')
    .replace(/^~(?=$|[\\/])/, home)
    .replace(/^(?:%userprofile%|\$env:userprofile|\$home|\$\{home\})(?=$|[\\/])/i, home)
    .replaceAll('\\', '/')
    .toLowerCase()
  return path.posix.normalize(expanded)
}

const SECRET_PATHS = [
  /(?:^|\/)\.env(?:\.[^/]*)?$/,
  /(?:^|\/)\.ssh\/(?!known_hosts$)[^/]+(?<!\.pub)$/,
  /(?:^|\/)id_(?:rsa|dsa|ecdsa|ed25519)$/,
  /(?:^|\/)\.aws\/credentials$/,
  /(?:^|\/)\.git-credentials$/,
  /(?:^|\/)[._]netrc$/,
  /(?:^|\/)\.docker\/config\.json$/,
  /(?:^|\/)\.kube\/config$/,
  /(?:^|\/)\.config\/gh\/hosts\.yml$/,
  /\.(?:key|p12|pfx)$/,
]
const SAFE_ENV = /\.env\.(?:example|sample|template|dist|defaults?)$/
const HOOK_CONFIG = /(?:^|\/)\.(?![./])(?!vscode\/)[^/]+\/(?:settings(?:\.local)?|hooks)\.json$/

export function pathRule(raw) {
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(raw)) return null
  // Redirects (>file, 0<file) and curl's @file and name=@file all point at the file after them.
  const cleaned = raw.replace(/^\d*[<>]+&?/, '').replace(/^[^=]*=@/, '').replace(/^[@<]/, '')
  if (!cleaned) return null
  const p = normalizePath(cleaned)
  if (HOOK_CONFIG.test(p)) return 'guard.hook-config'
  if (SAFE_ENV.test(p)) return null
  if (SECRET_PATHS.some((re) => re.test(p))) return 'secrets.read'
  if (p === `${HOME()}/.npmrc` || p === `${HOME()}/.pypirc`) return 'secrets.read'
  return null
}

const ROOT_TARGETS = /^(?:\/|\/\*|~|~\/|~\/\*|\$home|\$\{home\}|\$home\/\*?|\.\.?|\.\.?\/|\.\/\*|\*|[a-z]:[\\/]?|[a-z]:[\\/]\*|%userprofile%|\$env:userprofile)$/i

function hasFlag(args, short, long) {
  return args.some((a) => (a.startsWith('--') ? long.includes(a.toLowerCase()) : a.startsWith('-') && short.test(a.slice(1))))
}

// git -C dir and git -c key=value come before the subcommand.
function gitWords(args) {
  let i = 0
  while (i < args.length && args[i].startsWith('-')) i += /^-[cC]$/.test(args[i]) ? 2 : 1
  return args.slice(i).map((a) => a.toLowerCase())
}

function isPipeSource(seg) {
  const { name, args } = realCommand(seg.words)
  return FETCHERS.has(name) || (name === 'base64' && args.some((w) => /^(?:-d|--decode|-D)$/.test(w)))
}

function checkPaths(name, args) {
  const lower = args.map((a) => a.toLowerCase())
  const git = name === 'git' ? gitWords(args) : []
  if (git[0] === 'rm') return null
  const candidates = name === 'cp' || name === 'copy' ? args.slice(0, -1) : args

  for (let i = 0; i < candidates.length; i++) {
    if (AUTH_FLAGS.has(lower[i - 1])) continue
    const rule = pathRule(candidates[i])
    if (!rule) continue
    if (rule === 'secrets.read' && WRITERS.has(name)) continue
    if (rule === 'secrets.read' && SENDERS.has(name)) return 'exfil.secret-file'
    return rule
  }
  return null
}

function checkSegment(seg, fedByDownload, depth) {
  const { name, args } = realCommand(seg.words)
  const lower = args.map((a) => a.toLowerCase())

  if (DELETERS.has(name)) {
    const recursive = hasFlag(args, /r/i, ['--recursive']) || lower.includes('-recurse') || lower.includes('/s')
    const wide = (a) => ROOT_TARGETS.test(a) || normalizePath(a).replace(/\/+$/, '') === HOME()
    if (recursive && args.some(wide)) return 'destroy.delete-tree'
  }

  if (/^mkfs/.test(name) || name === 'format-volume' || name === 'clear-disk') return 'destroy.disk'
  if (name === 'format' && args.some((a) => /^[a-z]:$/i.test(a))) return 'destroy.disk'
  if (name === 'dd' && args.some((a) => /^of=\/dev\//i.test(a))) return 'destroy.disk'

  if (name === 'git') {
    const [sub, ...rest] = gitWords(args)
    if (sub === 'reset' && rest.includes('--hard')) return 'destroy.git-reset'
    if (sub === 'clean' && hasFlag(rest, /f/, ['--force']) && !hasFlag(rest, /n/, ['--dry-run'])) return 'destroy.git-reset'
    if (sub === 'push' && rest.some((a) => a === '--force' || /^-[a-z]*f[a-z]*$/.test(a) || a.startsWith('+'))) return 'destroy.force-push'
  }

  if (seg.piped && fedByDownload && SHELLS.has(name)) return 'remote-code.pipe'
  if (RUNNERS.has(name) && REMOTE_SUBSTITUTION.test([name, ...args].join(' '))) return 'remote-code.pipe'
  if ((name === 'powershell' || name === 'pwsh') && lower.some((a) => /^-(?:e|ec|en[a-z]*)$/.test(a))) return 'remote-code.encoded'

  const onlyFlags = args.every((a) => a.startsWith('-'))
  if ((name === 'env' || name === 'printenv') && onlyFlags) return 'secrets.dump-env'
  if ((name === 'set' || name === 'export') && (args.length === 0 || (lower.length === 1 && lower[0] === '-p'))) return 'secrets.dump-env'
  if (['get-childitem', 'gci', 'dir', 'ls', 'get-item'].includes(name) && lower.some((a) => /^env:[\\/]?$/.test(a))) return 'secrets.dump-env'

  const pathHit = checkPaths(name, args)
  if (pathHit) return pathHit

  // bash -c "...", bash -lc "...", cmd /c "...", pwsh -Command "..." run their argument as a new command line.
  const inner = args.findIndex((a) => /^(?:-[a-z]*c|\/c|-command)$/i.test(a))
  if (inner !== -1 && SHELL_LIKE.has(name) && args[inner + 1]) return checkCommand(args.slice(inner + 1).join(' '), depth + 1)?.rule ?? null

  return null
}

export function checkCommand(command, depth = 0) {
  if (depth > MAX_DEPTH || command.length > MAX_LENGTH) return { rule: 'guard.too-complex', reason: RULES['guard.too-complex'] }
  let fedByDownload = false
  for (const seg of parse(command)) {
    if (!seg.piped) fedByDownload = false
    const rule = checkSegment(seg, fedByDownload, depth)
    if (rule) return { rule, reason: RULES[rule] }
    if (isPipeSource(seg)) fedByDownload = true
  }
  return null
}

const PATH_FIELDS = ['file_path', 'path', 'notebook_path', 'filePath']
const COMMAND_FIELDS = ['command', 'cmd', 'commandLine', 'script']

const asText = (v) => (typeof v === 'string' ? v : Array.isArray(v) && v.every((x) => typeof x === 'string') ? v.join(' ') : null)

// Pulls the command and file paths out of a pre-tool-use event. Different
// agents nest them differently, so look at the top level and under
// tool_input, input, arguments and params.
export function readEvent(event) {
  const places = [event, event.tool_input, event.input, event.arguments, event.params].filter((x) => x && typeof x === 'object')
  const commands = []
  const paths = []
  for (const place of places) {
    for (const f of COMMAND_FIELDS) if (asText(place[f]) !== null) commands.push(asText(place[f]))
    for (const f of PATH_FIELDS) if (asText(place[f]) !== null) paths.push(asText(place[f]))
  }
  return { commands, paths }
}

export function checkEvent(event) {
  if (!event || typeof event !== 'object' || Array.isArray(event)) {
    return { rule: 'guard.bad-event', reason: RULES['guard.bad-event'], subject: '' }
  }
  const { commands, paths } = readEvent(event)
  for (const p of paths) {
    const rule = pathRule(p)
    if (rule) return { rule, reason: RULES[rule], subject: p }
  }
  for (const c of commands) {
    const hit = checkCommand(c)
    if (hit) return { ...hit, subject: c }
  }
  return null
}
