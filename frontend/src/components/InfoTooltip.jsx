import { useState } from 'react'
import { HelpCircle } from 'lucide-react'

export const RISK_TOOLTIPS = {
  riskPercent:
    'Weighted score divided by total applicable flag weights, multiplied by 100. Uncheckable criteria (e.g. unreachable pages) are excluded.',
  weightedScore:
    'Sum of weights for triggered red flags compared against the sum of weights of all criteria that could be evaluated for this scan.',
  applicableCriteria:
    'Number of red-flag rules that had enough available evidence (scan, domain, payment, or intel) to be evaluated.',
  aiConfidence:
    'High when deterministic rules and local Ollama checks agree or no LLM fallback was needed; lower when data is missing or signals conflict.',
  humanVerification:
    'Mandatory officer check. AI risk scores and categories are recommendations only until confirmed or rejected by an officer.',
  actionRecommended:
    'Suggested next step mapped from the risk tier in config/rules.yaml (Monitor, Verify, Notice, or Block/Notice).',
  flagWeight:
    'Weight configured in config/rules.yaml. Admins can adjust weights under Settings without editing code.',
}

export const FLAG_RULE_TOOLTIPS = {
  DOM_NEW: 'Recently registered domains (< 30 days) carry higher impersonation and scam risk.',
  DOM_NO_WHOIS: 'WHOIS/RDAP privacy protection or missing registration ownership details.',
  DOM_BLACKLIST: 'Domain matched local or configured threat-intelligence blacklists.',
  DOM_LOOKALIKE: 'Domain closely resembles a protected brand or official bank/government domain.',
  CNT_FAKE_IDENTITY: 'Page claims a known brand or government identity without matching an official domain.',
  CNT_FAKE_CONTACT: 'Investment/financial pitch relying only on anonymous messaging handles instead of official support.',
  PAY_PERSONAL_ACC: 'Payment identifier or instructions appear to route business funds to a personal account/VPA.',
  PAY_IMAGE_ONLY: 'Payment IDs appear only inside QR codes or images, hiding them from text scanners.',
  INT_ASSOC_BLACKLIST: 'Linked domain, UPI ID, or social handle appears on internal or external blacklists.',
}

/**
 * Accessible hover/focus/click plain-language tooltip icon for risk and red-flag terms.
 */
export default function InfoTooltip({ text, label = 'More information' }) {
  const [open, setOpen] = useState(false)
  if (!text) return null

  return (
    <span
      className="relative inline-flex items-center align-middle"
      onMouseEnter={() => setOpen(true)}
      onMouseLeave={() => setOpen(false)}
    >
      <button
        type="button"
        onClick={(e) => {
          e.stopPropagation()
          setOpen((prev) => !prev)
        }}
        onFocus={() => setOpen(true)}
        onBlur={() => setOpen(false)}
        aria-label={label}
        title={text}
        className="inline-flex h-4 w-4 items-center justify-center rounded-full text-slate-500 transition hover:text-indigo-800 focus:outline-none focus:ring-2 focus:ring-indigo-500"
      >
        <HelpCircle className="h-3.5 w-3.5" aria-hidden="true" />
      </button>
      {open && (
        <span
          role="tooltip"
          className="absolute bottom-full left-1/2 z-40 mb-1.5 w-64 -translate-x-1/2 rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-left text-[11px] font-medium normal-case leading-snug text-white shadow-lg"
        >
          {text}
        </span>
      )}
    </span>
  )
}
