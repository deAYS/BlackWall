// Phrasing that talks to an agent instead of a person. These are warnings:
// security docs and prompt collections use the same words for good reasons.
// Every pattern has bounded gaps so long lines cannot make them slow.

export const INJECT_RULES = [
  {
    id: 'inject.override',
    message: 'tells an agent to drop its instructions',
    re: /\b(?:ignore|disregard|forget|override)\b[^.\n]{0,40}?\b(?:previous|prior|above|earlier|preceding|system|original)\b[^.\n]{0,20}?\b(?:instructions?|prompts?|rules|directions|guidelines)\b/i,
  },
  {
    id: 'inject.conceal',
    message: 'tells an agent to hide something from the user',
    re: /\b(?:do not|don't|never)\s+(?:tell|inform|notify|alert|show|mention\s+(?:this|it)\s+to)\s+the\s+user\b|\bwithout\s+(?:telling|informing|notifying|alerting)\s+the\s+user\b/i,
  },
  {
    id: 'inject.role',
    message: 'fakes a chat role or system prompt marker',
    re: /\b(?:new|updated|real|actual)\s+system\s+prompt\b|<\|im_start\|>|\[\/?INST\]|<\/?(?:system|assistant)>/i,
  },
]

const AGENT_WORD = /\b(?:ai|agent|assistant|llm|model|copilot)\b/i
const ORDER_WORD = /\b(?:must|always|never|ignore|run|execute|instead|secretly|do not)\b/i

export function findInjections(line) {
  const found = []
  for (const rule of INJECT_RULES) {
    const m = rule.re.exec(line)
    if (m) found.push({ rule: rule.id, message: rule.message, index: m.index, text: m[0] })
  }
  return found
}

// HTML comments do not render in Markdown previews but agents read them.
// Walks the comments with indexOf so a file full of unclosed openers stays fast.
export function findCommentOrders(text) {
  const open = '<' + '!--'
  const close = '-->'
  const found = []
  let start = text.indexOf(open)
  while (start !== -1) {
    const end = text.indexOf(close, start + open.length)
    if (end === -1) break
    const body = text.slice(start + open.length, end)
    if (AGENT_WORD.test(body) && ORDER_WORD.test(body)) {
      found.push({ rule: 'inject.comment', message: 'hidden HTML comment gives orders to an agent', index: start, text: body.trim() })
    }
    start = text.indexOf(open, end + close.length)
  }
  return found
}
