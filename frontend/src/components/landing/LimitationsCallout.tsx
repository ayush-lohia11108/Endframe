import { Info } from "lucide-react";

export function LimitationsCallout() {
  return (
    <section id="limitations" className="scroll-mt-20 pb-20 sm:pb-28">
      <div className="mx-auto max-w-7xl px-4 sm:px-6 lg:px-8">
        <div className="mx-auto max-w-3xl rounded-2xl border border-amber-500/20 bg-amber-500/5 p-8">
          <div className="flex items-start gap-4">
            <div className="hidden rounded-lg bg-amber-500/10 p-2 sm:block">
              <Info className="h-5 w-5 text-amber-400" />
            </div>
            <div>
              <h3 className="text-lg font-semibold text-amber-300">
                Transparency Note
              </h3>
              <p className="mt-2 text-sm leading-relaxed text-muted-foreground">
                PhishGuard AI provides probabilistic phishing indicators based on
                static analysis, text classification, and domain reputation signals.
                Results are designed to <strong className="text-foreground">assist</strong> your
                judgment — not replace it. No automated tool can guarantee
                detection of every threat or confirm that a URL is completely safe.
                For critical decisions or enterprise environments, always consult
                your organisation&apos;s security team and established incident-response
                procedures.
              </p>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}
