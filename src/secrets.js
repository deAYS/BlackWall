// A short list of token formats that are almost never false alarms.
// This is not a full secret scanner. It catches the keys agents leak most.

const mixed = (s) => /[0-9]/.test(s) && /[a-z]/.test(s) && /[A-Z]/.test(s)

export const SECRET_RULES = [
  { id: 'secret.github', name: 'GitHub token', re: /\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{60,255})\b/g },
  { id: 'secret.aws', name: 'AWS access key ID', re: /\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/g, keep: (s) => !s.endsWith('EXAMPLE') },
  { id: 'secret.slack', name: 'Slack token', re: /\bxox[abprs]-[A-Za-z0-9-]{10,200}/g },
  { id: 'secret.stripe', name: 'Stripe live key', re: /\b[rs]k_live_[A-Za-z0-9]{20,200}\b/g },
  { id: 'secret.google', name: 'Google API key', re: /\bAIza[A-Za-z0-9_-]{35}(?![A-Za-z0-9_-])/g },
  { id: 'secret.npm', name: 'npm token', re: /\bnpm_[A-Za-z0-9]{36}\b/g },
  { id: 'secret.api-key', name: 'sk- API key', re: /\bsk-[A-Za-z0-9_-]{32,300}/g, keep: mixed },
  { id: 'secret.private-key', name: 'private key', re: /-----BEGIN (?:[A-Z]+ )*PRIVATE KEY(?: BLOCK)?-----/g },
]

export function findSecrets(line) {
  const found = []
  for (const rule of SECRET_RULES) {
    for (const m of line.matchAll(rule.re)) {
      if (rule.keep && !rule.keep(m[0])) continue
      found.push({ rule: rule.id, name: rule.name, index: m.index, value: m[0] })
    }
  }
  return found
}

// Shows the prefix that identifies the kind of token and nothing else.
export function preview(value, ruleId) {
  if (ruleId === 'secret.private-key') return 'header'
  return `${value.slice(0, 4)}... (${value.length} chars)`
}

const PEM_BLOCK = /-----BEGIN (?:[A-Z]+ )*PRIVATE KEY(?: BLOCK)?-----[\s\S]*?(?:-----END (?:[A-Z]+ )*PRIVATE KEY(?: BLOCK)?-----|$)/g

export function redactSecrets(text) {
  let count = 0
  let out = text.replace(PEM_BLOCK, () => {
    count++
    return '[redacted: private key]'
  })
  for (const rule of SECRET_RULES) {
    out = out.replace(rule.re, (m) => {
      if (rule.keep && !rule.keep(m)) return m
      count++
      return `[redacted: ${rule.name}]`
    })
  }
  return { text: out, count }
}
