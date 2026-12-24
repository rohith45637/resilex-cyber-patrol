import {
  AtSign,
  Coins,
  CreditCard,
  Facebook,
  Globe,
  Hash,
  Instagram,
  Link2,
  Mail,
  MessageCircle,
  Phone,
  Send,
  Share2,
  Wallet,
} from 'lucide-react'

/**
 * Visual metadata (label, color classes, icon, and priority) for each Phase 2 indicator type.
 * Colors always pair with an icon and text label so status is never conveyed by color alone.
 */
export const INDICATOR_TYPE_META = {
  url: {
    label: 'URL',
    icon: Link2,
    badgeClass: 'border-rose-300 bg-rose-50 text-rose-950',
    highlightClass: 'bg-rose-100 text-rose-950 border-b-2 border-rose-500',
    priority: 9,
  },
  domain: {
    label: 'Domain',
    icon: Globe,
    badgeClass: 'border-blue-300 bg-blue-50 text-blue-950',
    highlightClass: 'bg-blue-100 text-blue-950 border-b-2 border-blue-500',
    priority: 4,
  },
  payment_link: {
    label: 'Payment Link',
    icon: CreditCard,
    badgeClass: 'border-red-400 bg-red-50 text-red-950',
    highlightClass: 'bg-red-100 text-red-950 border-b-2 border-red-600',
    priority: 12,
  },
  upi_id: {
    label: 'UPI ID',
    icon: Wallet,
    badgeClass: 'border-amber-400 bg-amber-50 text-amber-950',
    highlightClass: 'bg-amber-100 text-amber-950 border-b-2 border-amber-600',
    priority: 11,
  },
  crypto_wallet: {
    label: 'Crypto Wallet',
    icon: Coins,
    badgeClass: 'border-orange-400 bg-orange-50 text-orange-950',
    highlightClass: 'bg-orange-100 text-orange-950 border-b-2 border-orange-600',
    priority: 11,
  },
  telegram: {
    label: 'Telegram',
    icon: Send,
    badgeClass: 'border-sky-400 bg-sky-50 text-sky-950',
    highlightClass: 'bg-sky-100 text-sky-950 border-b-2 border-sky-600',
    priority: 10,
  },
  whatsapp: {
    label: 'WhatsApp',
    icon: MessageCircle,
    badgeClass: 'border-emerald-400 bg-emerald-50 text-emerald-950',
    highlightClass: 'bg-emerald-100 text-emerald-950 border-b-2 border-emerald-600',
    priority: 10,
  },
  instagram: {
    label: 'Instagram',
    icon: Instagram,
    badgeClass: 'border-pink-400 bg-pink-50 text-pink-950',
    highlightClass: 'bg-pink-100 text-pink-950 border-b-2 border-pink-600',
    priority: 10,
  },
  facebook: {
    label: 'Facebook',
    icon: Facebook,
    badgeClass: 'border-indigo-400 bg-indigo-50 text-indigo-950',
    highlightClass: 'bg-indigo-100 text-indigo-950 border-b-2 border-indigo-600',
    priority: 10,
  },
  social_url: {
    label: 'Social URL',
    icon: Share2,
    badgeClass: 'border-purple-400 bg-purple-50 text-purple-950',
    highlightClass: 'bg-purple-100 text-purple-950 border-b-2 border-purple-600',
    priority: 8,
  },
  social_handle: {
    label: 'Social Handle',
    icon: AtSign,
    badgeClass: 'border-amber-400 bg-amber-50 text-amber-950',
    highlightClass: 'bg-amber-100 text-amber-950 border-b-2 border-amber-500',
    priority: 8,
  },
  email: {
    label: 'Email',
    icon: Mail,
    badgeClass: 'border-teal-400 bg-teal-50 text-teal-950',
    highlightClass: 'bg-teal-100 text-teal-950 border-b-2 border-teal-600',
    priority: 9,
  },
  phone: {
    label: 'Phone',
    icon: Phone,
    badgeClass: 'border-violet-400 bg-violet-50 text-violet-950',
    highlightClass: 'bg-violet-100 text-violet-950 border-b-2 border-violet-600',
    priority: 7,
  },
  other_id: {
    label: 'Other ID',
    icon: Hash,
    badgeClass: 'border-slate-400 bg-slate-100 text-slate-900',
    highlightClass: 'bg-slate-200 text-slate-950 border-b-2 border-slate-600',
    priority: 6,
  },
}

const DEFAULT_META = {
  label: 'Indicator',
  icon: AtSign,
  badgeClass: 'border-slate-400 bg-slate-100 text-slate-900',
  highlightClass: 'bg-slate-200 text-slate-950 border-b-2 border-slate-600',
  priority: 1,
}

export function getIndicatorMeta(type) {
  const key = (type || '').toLowerCase()
  return (
    INDICATOR_TYPE_META[key] || {
      ...DEFAULT_META,
      label: type ? String(type).replace(/_/g, ' ').toUpperCase() : 'Indicator',
    }
  )
}

function escapeRegex(value) {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
}

/**
 * Build tolerant regexes for an extracted indicator's normalized value so
 * defanged URLs (`hxxps://`, `[.]`, `(.)`, spaced URLs) and formatted Indian
 * phone numbers (`+91-9000000101`, `090000 00101`) still highlight inline.
 */
function buildCandidatePatterns(indicator) {
  const value = String(indicator?.value || '').trim()
  if (!value) return []

  const type = String(indicator?.type || '').toLowerCase()
  const patterns = []

  if (type === 'url' || type === 'payment_link' || type === 'social_url' || type === 'instagram' || type === 'facebook' || type === 'telegram' || type === 'whatsapp') {
    let working = value
    let schemePrefix = ''

    const schemeMatch = working.match(/^(https?):\/\/(.+)$/i)
    if (schemeMatch) {
      const proto = schemeMatch[1].toLowerCase()
      const sOpt = proto === 'https' ? 's' : ''
      schemePrefix = `(?:h[tx]{2}p${sOpt}|https?)\\s*(?:\\[?://\\]?|://|:\\s*/\\s*/)\\s*`
      working = schemeMatch[2]
    } else if (/^(t\.me|wa\.me|chat\.whatsapp\.com|instagram\.com|facebook\.com|rzp\.io)\//i.test(working)) {
      schemePrefix = `(?:(?:h[tx]{2}ps?|https?)\\s*(?:\\[?://\\]?|://)\\s*)?(?:www\\s*(?:\\[\\.\\]|\\(\\.\\)|\\{\\.\\}|\\.)\\s*)?`
    }

    if (schemePrefix || working.includes('.')) {
      const pieces = working.split('/').map((segment) => {
        const dotParts = segment.split('.').map((p) => {
          const hyphenParts = p.split('-').map(escapeRegex)
          return hyphenParts.join('\\s*-\\s*')
        })
        return dotParts.join('\\s*(?:\\[\\.\\]|\\(\\.\\)|\\{\\.\\}|\\.)\\s*')
      })
      const bodyRegex = pieces.join('\\s*/\\s*')
      patterns.push(new RegExp(`${schemePrefix}${bodyRegex}`, 'gi'))
    }
  }

  if (type === 'domain') {
    const dotParts = value.split('.').map((p) => p.split('-').map(escapeRegex).join('\\s*-\\s*'))
    const domainRegex = dotParts.join('\\s*(?:\\[\\.\\]|\\(\\.\\)|\\{\\.\\}|\\.)\\s*')
    patterns.push(new RegExp(`(?<![A-Za-z0-9@._-])${domainRegex}(?![A-Za-z0-9-])`, 'gi'))
  }

  if (type === 'phone' || type === 'whatsapp') {
    const digits = value.replace(/\D/g, '')
    if (digits.length >= 10) {
      const localTen = digits.slice(-10)
      const digitPattern = localTen.split('').join('[\\s\\-().]*')
      patterns.push(
        new RegExp(`(?:\\+?91[\\s\\-().]*|0[\\s\\-().]*)?${digitPattern}(?!\\d)`, 'g'),
      )
    }
  }

  if (type === 'telegram' && value.startsWith('t.me/')) {
    const handle = value.slice(5)
    if (handle) {
      patterns.push(new RegExp(`@${escapeRegex(handle)}(?![A-Za-z0-9_])`, 'gi'))
    }
  }

  if (
    (type === 'social_handle' ||
      type === 'telegram' ||
      type === 'instagram' ||
      type === 'facebook') &&
    value.startsWith('@')
  ) {
    patterns.push(new RegExp(`${escapeRegex(value)}(?![A-Za-z0-9_])`, 'gi'))
  }

  // Exact literal case-insensitive fallback (handles upi_id, email, crypto_wallet, handles, etc.)
  const boundaryLeft = /^[A-Za-z0-9]/.test(value) ? '(?<![A-Za-z0-9])' : ''
  const boundaryRight = /[A-Za-z0-9]$/.test(value) ? '(?![A-Za-z0-9])' : ''
  patterns.push(new RegExp(`${boundaryLeft}${escapeRegex(value)}${boundaryRight}`, 'gi'))

  return patterns
}

/**
 * Split `text` into plain and highlighted segments using extracted `indicators`.
 * Resolves overlaps by keeping longer matches first, then higher type priority.
 */
export function segmentTextWithIndicators(text, indicators) {
  if (!text) return [{ text: '', indicator: null }]
  if (!Array.isArray(indicators) || indicators.length === 0) {
    return [{ text, indicator: null }]
  }

  const candidates = []
  for (const ind of indicators) {
    const patterns = buildCandidatePatterns(ind)
    const meta = getIndicatorMeta(ind.type)
    for (const regex of patterns) {
      regex.lastIndex = 0
      let match
      while ((match = regex.exec(text)) !== null) {
        if (!match[0]) {
          regex.lastIndex += 1
          continue
        }
        candidates.push({
          start: match.index,
          end: match.index + match[0].length,
          length: match[0].length,
          priority: meta.priority,
          indicator: ind,
        })
      }
    }
  }

  if (candidates.length === 0) {
    return [{ text, indicator: null }]
  }

  // Sort: earliest start? No, sort by longest match then highest priority, then earliest start
  candidates.sort((a, b) => {
    if (b.length !== a.length) return b.length - a.length
    if (b.priority !== a.priority) return b.priority - a.priority
    return a.start - b.start
  })

  const accepted = []
  for (const cand of candidates) {
    const overlaps = accepted.some(
      (item) => cand.start < item.end && cand.end > item.start,
    )
    if (!overlaps) {
      accepted.push(cand)
    }
  }

  accepted.sort((a, b) => a.start - b.start)

  const segments = []
  let cursor = 0
  for (const item of accepted) {
    if (item.start > cursor) {
      segments.push({ text: text.slice(cursor, item.start), indicator: null })
    }
    segments.push({
      text: text.slice(item.start, item.end),
      indicator: item.indicator,
    })
    cursor = item.end
  }

  if (cursor < text.length) {
    segments.push({ text: text.slice(cursor), indicator: null })
  }

  return segments
}
