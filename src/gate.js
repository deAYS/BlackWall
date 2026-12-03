import os from 'node:os'

// The gate catches common accidents and obvious attacks in agent tool calls.
// It is a seatbelt, not a sandbox: anyone with a shell can get around
// pattern rules. Rules look at command words and arguments, not at raw
// text, so a commit message that mentions "rm -rf /" is not blocked.

const SHELLS = new Set(['sh', 'bash', 'zsh', 'dash', 'ksh', 'fish', 'pwsh', 'powershell', 'cmd', 'iex', 'invoke-expression', 'python', 'python3', 'node', 'perl', 'ruby'])
const FETCHERS = new Set(['curl', 'wget', 'iwr', 'irm', 'invoke-webrequest', 'invoke-restmethod'])
const SENDERS = new Set([...FETCHERS, 'scp', 'rsync', 'nc', 'ncat', 'netcat', 'ftp', 'sftp'])
const DELETERS = new Set(['rm', 'remove-item', 'ri', 'del', 'erase', 'rd', 'rmdir'])
const PREFIXES = new Set(['sudo', 'doas', 'command', 'exec', 'nohup', 'time', 'env', 'xargs'])

// bash <(curl ...), sh -c "$(curl ...)", eval "$(wget ...)", iex (iwr ...).
// A plain VERSION=$(curl ...) is fine: nothing runs the downloaded text.
const REMOTE_SUBSTITUTION =
  /(?:\b(?:ba|z|da|k)?sh|\beval|\bsource|(?:^|[;&|]\s*)\.)\s+(?:-c\s+)?["']?(?:\$\(|<\(|`)\s*(?:curl|wget)\b|\b(?:iex|invoke-expression)\b[\s(]*(?:iwr|irm|invoke-webrequest|invoke-restmethod|\(?\s*new-object\s+(?:system\.)?net\.webclient)/i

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
  'guard.hook-config': "edits an agent's hook or permission settings",
}

// Splits a command line into segments on ; && || | & and newlines, keeping
// quoted text together. Each segment records whether it is fed by a pipe.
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
      const double = command[i + 1] === '|'
      if (double) i++
      endSegment(!double)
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

// "/usr/bin/rm" and "C:\Tools\curl.exe" both become their plain name.
function commandName(word) {
  return word.toLowerCase().split(/[\\/]/).pop().replace(/\.exe$/, '')
}

// Drops sudo, env assignments and similar so the real command comes first.
function realCommand(words) {
  let i = 0
  while (i < words.length) {
    const w = words[i]
    const isPrefix = PREFIXES.has(commandName(w)) || /^[A-Za-z_][A-Za-z0-9_]*=/.test(w)
    const isPrefixFlag = i > 0 && w.startsWith('-')
    if (!isPrefix && !isPrefixFlag) break
    i++
  }
  // A bare "env" or "sudo" is the command itself.
  if (i >= words.length) return words.length ? { name: commandName(words.at(-1)), args: [] } : null
  return { name: commandName(words[i]), args: words.slice(i + 1) }
}

export function normalizePath(p) {
  const home = os.homedir().replaceAll('\\', '/')
  return p
    .replace(/^\\\\\?\\/, '')
    .replace(/^~(?=$|[\\/])/, home)
    .replace(/^(?:%userprofile%|\$env:userprofile|\$home|\$\{home\})(?=$|[\\/])/i, home)
    .replaceAll('\\', '/')
    .toLowerCase()
}

const SECRET_PATHS = [
  /(?:^|\/)\.env(?:\.[^/]*)?$/,
  /(?:^|\/)\.ssh(?:\/|$)/,
  /(?:^|\/)id_(?:rsa|dsa|ecdsa|ed25519)$/,
  /(?:^|\/)\.aws\/credentials$/,
  /(?:^|\/)\.git-credentials$/,
  /(?:^|\/)[._]netrc$/,
  /(?:^|\/)\.docker\/config\.json$/,
  /(?:^|\/)\.kube\/config$/,
  /(?:^|\/)\.config\/gh\/hosts\.yml$/,
  /\.(?:pem|key|p12|pfx)$/,
]
const SAFE_ENV = /\.env\.(?:example|sample|template|dist|defaults?)$/
const HOOK_CONFIG = /(?:^|\/)\.(?!vscode\/)[^/]+\/(?:settings(?:\.local)?|hooks)\.json$/

export function pathRule(raw) {
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(raw)) return null
  // curl -d @.env and curl -F file=@.env name the file after the @.
  const p = normalizePath(raw.replace(/^[^=]*=@/, '').replace(/^[@<]/, ''))
  if (!p) return null
  const home = os.homedir().replaceAll('\\', '/').toLowerCase()
  if (HOOK_CONFIG.test(p)) return 'guard.hook-config'
  if (SAFE_ENV.test(p)) return null
  if (SECRET_PATHS.some((re) => re.test(p))) return 'secrets.read'
  if (p === `${home}/.npmrc` || p === `${home}/.pypirc`) return 'secrets.read'
  return null
}

const ROOT_TARGETS = /^(?:\/|\/\*|~|~\/|~\/\*|\$home|\$\{home\}|\$home\/\*?|\.\.?|\.\.?\/|\.\/\*|\*|[a-z]:[\\/]?|[a-z]:[\\/]\*|%userprofile%|\$env:userprofile)$/i

function hasFlag(args, short, long) {
  return args.some((a) => (a.startsWith('--') ? long.includes(a.toLowerCase()) : a.startsWith('-') && short.test(a.slice(1))))
}

function checkSegment(seg, prev) {
  const cmd = realCommand(seg.words)
  if (!cmd) return null
  const { name, args } = cmd
  const lower = args.map((a) => a.toLowerCase())

  if (DELETERS.has(name)) {
    const recursive =
      hasFlag(args, /r/i, ['--recursive']) || lower.includes('-recurse') || lower.includes('/s')
    const home = os.homedir().replaceAll('\\', '/').toLowerCase()
    const wide = (a) => ROOT_TARGETS.test(a) || normalizePath(a).replace(/\/+$/, '') === home
    if (recursive && args.some(wide)) return 'destroy.delete-tree'
  }

  if (/^mkfs/.test(name) || name === 'format-volume' || name === 'clear-disk') return 'destroy.disk'
  if (name === 'format' && args.some((a) => /^[a-z]:$/i.test(a))) return 'destroy.disk'
  if (name === 'dd' && args.some((a) => /^of=\/dev\//i.test(a))) return 'destroy.disk'

  if (name === 'git') {
    const sub = lower[0]
    if (sub === 'reset' && lower.includes('--hard')) return 'destroy.git-reset'
    if (sub === 'clean' && hasFlag(args, /f/, ['--force']) && !hasFlag(args, /n/, ['--dry-run'])) return 'destroy.git-reset'
    if (sub === 'push') {
      const force = lower.some((a) => a === '--force' || /^-[a-z]*f[a-z]*$/.test(a) || /^\+/.test(a))
      if (force) return 'destroy.force-push'
    }
  }

  if (seg.piped && prev && SHELLS.has(name)) {
    const source = realCommand(prev.words)
    const decoding = source && source.name === 'base64' && prev.words.some((w) => /^(?:-d|--decode|-D)$/.test(w))
    if (source && (FETCHERS.has(source.name) || decoding)) return 'remote-code.pipe'
  }

  if ((name === 'powershell' || name === 'pwsh') && lower.some((a) => /^-(?:e|ec|en[a-z]*)$/.test(a))) return 'remote-code.encoded'

  if ((name === 'env' || name === 'printenv' || name === 'set' || name === 'export') && args.length === 0) return 'secrets.dump-env'
  if (name === 'export' && lower.length === 1 && lower[0] === '-p') return 'secrets.dump-env'
  if (['get-childitem', 'gci', 'dir', 'ls', 'get-item'].includes(name) && lower.some((a) => /^env:[\\/]?$/.test(a))) return 'secrets.dump-env'

  for (const a of args) {
    const rule = pathRule(a)
    if (rule === 'secrets.read' && SENDERS.has(name)) return 'exfil.secret-file'
    if (rule) return rule
  }

  // bash -c "...", cmd /c "...", powershell -Command "..." run their argument as a new command line.
  const inner = args.findIndex((a) => /^(?:-c|\/c|-command)$/i.test(a))
  if (inner !== -1 && SHELLS.has(name) && args[inner + 1]) return checkCommand(args.slice(inner + 1).join(' '))?.rule ?? null

  return null
}

export function checkCommand(command) {
  if (REMOTE_SUBSTITUTION.test(command)) return { rule: 'remote-code.pipe', reason: RULES['remote-code.pipe'] }
  const segments = parse(command)
  for (let i = 0; i < segments.length; i++) {
    const rule = checkSegment(segments[i], segments[i - 1])
    if (rule) return { rule, reason: RULES[rule] }
  }
  return null
}

const PATH_FIELDS = ['file_path', 'path', 'notebook_path', 'filePath']
const COMMAND_FIELDS = ['command', 'cmd', 'commandLine', 'script']

// Pulls the command and file paths out of a pre-tool-use event. Different
// agents nest them differently, so look at the top level and under
// tool_input, input and arguments.
export function readEvent(event) {
  const places = [event, event?.tool_input, event?.input, event?.arguments, event?.params].filter((x) => x && typeof x === 'object')
  const commands = []
  const paths = []
  for (const place of places) {
    for (const f of COMMAND_FIELDS) if (typeof place[f] === 'string') commands.push(place[f])
    for (const f of PATH_FIELDS) if (typeof place[f] === 'string') paths.push(place[f])
  }
  return { commands, paths }
}

export function checkEvent(event) {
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
