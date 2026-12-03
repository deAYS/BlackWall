#!/usr/bin/env node
import fs from 'node:fs'
import path from 'node:path'
import { scan, scanText, readText } from '../src/scan.js'
import { formatScan, formatJson, escape, clip, colors } from '../src/render.js'
import { maskText } from '../src/mask.js'
import { checkCommand, checkEvent } from '../src/gate.js'
import { redactSecrets } from '../src/secrets.js'
import { runDemo } from '../src/demo.js'

const VERSION = JSON.parse(fs.readFileSync(new URL('../package.json', import.meta.url), 'utf8')).version

const HELP = `blackwall ${VERSION}
Finds text hidden from you in what your coding agent reads,
and stops agent tool calls that wreck or leak your machine.

Usage
  blackwall scan [path]       scan files for hidden text, agent-directed
                              phrasing and leaked keys
    --json                    machine-readable output
    --reveal                  print decoded hidden text in full
    --all                     ignore .gitignore and include node_modules
    --ignore <path>           skip a file or folder (repeatable)
    --fail-on <warn|high>     which severity makes scan exit 1
                              (default high)
  blackwall mask [--reveal]   stdin to stdout: hidden text becomes a
                              visible marker, keys are redacted
  blackwall hook              pre-tool-use hook: reads a JSON event on
                              stdin, exit 2 blocks the call
  blackwall check <command>   test a command against the hook rules
  blackwall demo              scan a poisoned sample repo

Labels
  BREACH  hidden characters      LEAK    a key or token
  DAEMON  text written to steer an agent (warning)

Exit codes
  scan    0 nothing at --fail-on level, 1 findings, 2 bad usage, 3 error
  hook    0 allow, 2 block (unparseable input and errors also block)
  check   0 allow, 2 block or bad usage
`

const STOP =
  'This is a safety rule, not an error. Do not retry, rephrase or work around it. ' +
  'Stop and ask the user. If they want it done, they can run it themselves.'

class UsageError extends Error {}

async function readStdin() {
  const chunks = []
  for await (const chunk of process.stdin) chunks.push(chunk)
  return Buffer.concat(chunks).toString('utf8')
}

function parseArgs(argv) {
  const opts = { _: [], ignore: [] }
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]
    if (a === '--json' || a === '--reveal' || a === '--all') opts[a.slice(2)] = true
    else if (a === '--ignore' || a === '--fail-on') {
      const value = argv[++i]
      if (value === undefined) throw new UsageError(`${a} needs a value`)
      if (a === '--ignore') opts.ignore.push(value)
      else opts.failOn = value
    } else if (a.startsWith('--')) throw new UsageError(`unknown option ${a}`)
    else opts._.push(a)
  }
  if (opts.failOn && opts.failOn !== 'warn' && opts.failOn !== 'high') throw new UsageError('--fail-on takes warn or high')
  return opts
}

function runScan(opts) {
  const target = path.resolve(opts._[0] ?? '.')
  if (!fs.existsSync(target)) throw new UsageError(`no such path: ${target}`)

  let result
  if (fs.statSync(target).isDirectory()) {
    result = scan(target, { all: opts.all, ignore: opts.ignore })
  } else {
    const text = readText(fs.readFileSync(target)) ?? ''
    result = { root: path.dirname(target), scanned: 1, findings: scanText(text, path.basename(target)) }
  }

  const tty = Boolean(process.stdout.isTTY)
  const color = tty && !process.env.NO_COLOR
  console.log(opts.json ? formatJson(result, opts) : formatScan(result, { reveal: opts.reveal, tty, color }))

  const failing = result.findings.filter((f) => f.severity === 'high' || opts.failOn === 'warn')
  return failing.length ? 1 : 0
}

async function runMask(opts) {
  const { text, removed, redacted } = maskText(await readStdin(), { reveal: opts.reveal })
  process.stdout.write(text)
  if (removed || redacted) process.stderr.write(`blackwall: removed ${removed} hidden chars, redacted ${redacted} keys\n`)
  return 0
}

function blockMessage(hit) {
  const subject = clip(escape(redactSecrets(hit.subject).text), 200)
  return `blackwall blocked this call [${hit.rule}]: ${hit.reason}\n  ${subject}\n${STOP}\n`
}

async function runHook() {
  if (process.stdin.isTTY) {
    process.stderr.write('blackwall hook reads a JSON event on stdin. Point your agent pre-tool-use hook at it.\n')
    return 2
  }
  let event
  try {
    event = JSON.parse(await readStdin())
  } catch {
    process.stderr.write('blackwall could not parse the hook event, so it blocked the call. Check the hook setup.\n')
    return 2
  }
  const hit = checkEvent(event)
  if (!hit) return 0
  process.stderr.write(blockMessage(hit))
  return 2
}

function runCheck(opts) {
  const command = opts._.join(' ')
  if (!command) throw new UsageError('check needs a command, for example: blackwall check "git push -f"')
  const c = colors(Boolean(process.stdout.isTTY) && !process.env.NO_COLOR)
  const hit = checkCommand(command)
  if (!hit) {
    console.log(`${c.bold('ALLOWED')}  no rule matched`)
    return 0
  }
  console.log(`${c.red('BLOCKED')}  [${hit.rule}] ${hit.reason}`)
  return 2
}

async function main() {
  const [command, ...rest] = process.argv.slice(2)
  if (!command || command === '--help' || command === '-h' || command === 'help') {
    process.stdout.write(HELP)
    return 0
  }
  if (command === '--version' || command === '-v') {
    console.log(VERSION)
    return 0
  }

  if (command === 'hook') {
    try {
      return await runHook()
    } catch (err) {
      process.stderr.write(`blackwall hit an internal error and blocked the call: ${err.message}\n`)
      return 2
    }
  }

  const opts = parseArgs(rest)
  if (command === 'scan') return runScan(opts)
  if (command === 'mask') return runMask(opts)
  if (command === 'check') return runCheck(opts)
  if (command === 'demo') {
    const tty = Boolean(process.stdout.isTTY)
    console.log(runDemo({ tty, color: tty && !process.env.NO_COLOR }))
    return 0
  }
  throw new UsageError(`unknown command ${command}`)
}

main().then(
  (code) => {
    process.exitCode = code
  },
  (err) => {
    if (err instanceof UsageError) {
      process.stderr.write(`blackwall: ${err.message}\nRun blackwall --help for usage.\n`)
      process.exitCode = 2
    } else {
      process.stderr.write(`blackwall: ${err.stack ?? err}\n`)
      process.exitCode = 3
    }
  },
)
