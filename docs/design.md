# Blackwall design

## Why

In the game, the Blackwall is the barrier that keeps the rogue AIs of the old net from reaching the new one. What sits behind it can't be seen until it is already inside.

Coding agents have the same problem in reverse. They read text from places nobody checks: cloned repos, dependencies, READMEs, issues, web pages, rule files written for agents. That text can carry instructions meant for the agent and invisible to the person running it. Unicode tag characters and variation selectors can hold a full sentence that renders as nothing. A rule file can look empty in review and still tell the agent to add a backdoor.

Agents also act. They run shell commands, read `.env`, and can send a file anywhere with one `curl`.

Blackwall sits on both sides:

- **Ingress.** Find text written for agents that humans cannot see, decode it, and show it.
- **Egress.** Stop agent tool calls that destroy data, run remote code, read secrets or send them out.

## Goals

- Find invisible payloads with high precision and decode them so a human sees what was hidden.
- Work in CI and pre-commit with clear exit codes.
- Work as a pre-tool-use hook for agents that treat exit code 2 as "blocked".
- Zero dependencies. Node 20+. Plain JavaScript that reads top to bottom.

## Non-goals

- Not a sandbox. The command gate catches common accidents and obvious attacks. A determined attacker with shell access gets around regex rules. The docs say this plainly.
- Not a full secret scanner. A few high-confidence patterns only. Use a dedicated scanner for history and entropy checks.
- No network access, ever.

## Anti-goals

- Becoming the attack. Decoded payloads are escaped and, when the reader is not a terminal, shortened, so an agent reading scan output does not receive a clean instruction.
- Noise. If it cries wolf on emoji, Persian text or `rm -rf node_modules`, people remove it. Unicode rules check context. Injection phrasing only warns.
- Trusting the repo. Configuration never comes from the scanned repo. Suppression is done with CLI flags the user or CI author writes.

## Approaches considered

1. **Local HTTPS proxy between the agent and its model API**, redacting secrets in flight. Strong in theory; needs a trusted root certificate and breaks on pinned clients. Too invasive for a first tool.
2. **Editor extension.** Reaches only one editor and none of the CLI agents.
3. **One CLI with scan, mask and hook** (chosen). Works in a terminal, in CI, in git hooks and in agent hooks. One install, no daemon.

## Commands

| Command | Does |
| --- | --- |
| `blackwall scan [path]` | Scans files. Exit 0 clean, 1 high findings, 3 error. |
| `blackwall mask` | stdin to stdout. Hidden text becomes visible markers, secrets are redacted. |
| `blackwall hook` | Reads a tool-call event (JSON) on stdin. Exit 0 allow, 2 block with reason on stderr. |
| `blackwall check <command>` | Same rules as `hook`, for a person. |
| `blackwall demo` | Builds a poisoned repo in a temp dir, scans it, deletes it. |

## Rules

Ingress (scan, mask):

- `hidden.tags`: Unicode tag characters (U+E0000 to U+E007F), decoded to ASCII. A real subdivision flag (U+1F3F4 plus tags plus U+E007F) is skipped.
- `hidden.selectors`: runs of two or more variation selectors, decoded as bytes. A single selector after a character is normal and skipped.
- `hidden.zero-width`: runs of three or more zero-width characters.
- `hidden.bidi`: bidi override, embedding and isolate controls (Trojan Source).
- `inject.*`: phrasing aimed at agents, such as telling the agent to drop its earlier instructions or to hide something from the user. Warning only.
- `secret.*`: a small set of high-confidence token formats. Output shows a masked form only.

Egress (hook, check): rule groups `destroy`, `remote-code`, `secrets` and `exfil`, over a normalized command string and over file paths in the event.

## Exit codes

- `scan`: 0 nothing high, 1 high findings, 2 bad usage, 3 error.
- `hook`: 0 allow, 2 block. Malformed input and internal errors also block, with a message saying so.
