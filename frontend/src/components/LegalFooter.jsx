import { ShieldCheck } from 'lucide-react'

/**
 * Mandatory passive legal-safety footer displayed across all screens.
 */
export default function LegalFooter() {
  return (
    <footer className="border-t border-slate-300 bg-white px-6 py-4 text-slate-800">
      <div className="mx-auto flex max-w-7xl items-center justify-center gap-3 text-center text-base font-medium">
        <ShieldCheck
          className="h-5 w-5 shrink-0 text-indigo-800"
          aria-hidden="true"
        />
        <p>
          Passive inspection only. No payments, no credentials. AI output is a
          recommendation only; officer verification is mandatory.
        </p>
      </div>
    </footer>
  )
}
