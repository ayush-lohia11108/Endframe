import {
  ShieldAlert,
  Gauge,
  Tag,
  Search,
  Brain,
  ClipboardCheck,
  AlertTriangle,
} from "lucide-react";

export function PhishingDnaPreview() {
  return (
    <section id="phishing-dna" className="scroll-mt-20 py-20 sm:py-28">
      <div className="mx-auto max-w-7xl px-4 sm:px-6 lg:px-8">
        {/* Section header */}
        <div className="mx-auto max-w-2xl text-center">
          <h2 className="text-3xl font-bold tracking-tight sm:text-4xl">
            Phishing DNA Report
          </h2>
          <p className="mt-4 text-lg text-muted-foreground">
            Every scan produces a structured, evidence-grounded report — not just a
            label. Here&apos;s a sample of what you&apos;ll see.
          </p>
        </div>

        {/* Sample report card */}
        <div className="mx-auto mt-14 max-w-4xl overflow-hidden rounded-2xl border border-border bg-card shadow-xl">
          {/* Header bar */}
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-border bg-red-500/5 px-6 py-4">
            <div className="flex items-center gap-3">
              <ShieldAlert className="h-5 w-5 text-red-400" />
              <span className="text-xs font-semibold uppercase tracking-widest text-red-400">
                Sample Report
              </span>
            </div>
            <span className="rounded-md bg-muted/60 px-3 py-1 text-xs font-mono text-muted-foreground">
              secure-banklogin.suspicious-domain.com/verify
            </span>
          </div>

          <div className="grid gap-0 divide-y divide-border md:grid-cols-7 md:divide-x md:divide-y-0">
            {/* Left column: score + level */}
            <div className="flex flex-col items-center justify-center gap-3 p-8 md:col-span-2">
              {/* Risk Score */}
              <div className="relative flex h-28 w-28 items-center justify-center">
                <svg className="h-28 w-28 -rotate-90" viewBox="0 0 120 120">
                  <circle
                    cx="60"
                    cy="60"
                    r="52"
                    fill="none"
                    stroke="currentColor"
                    strokeWidth="8"
                    className="text-muted/30"
                  />
                  <circle
                    cx="60"
                    cy="60"
                    r="52"
                    fill="none"
                    stroke="currentColor"
                    strokeWidth="8"
                    strokeDasharray={`${(88 / 100) * 2 * Math.PI * 52} ${2 * Math.PI * 52}`}
                    strokeLinecap="round"
                    className="text-red-500"
                  />
                </svg>
                <span className="absolute text-2xl font-bold">
                  88<span className="text-sm font-normal text-muted-foreground">/100</span>
                </span>
              </div>
              <div className="flex items-center gap-2">
                <Gauge className="h-4 w-4 text-red-400" />
                <span className="text-sm font-semibold text-red-400">Risk Score</span>
              </div>

              {/* Risk Level */}
              <div className="mt-2 rounded-lg border border-red-500/20 bg-red-500/10 px-4 py-2 text-center">
                <span className="text-xs font-medium uppercase tracking-wide text-muted-foreground">
                  Risk Level
                </span>
                <p className="mt-0.5 text-lg font-bold text-red-400">High Risk</p>
              </div>
            </div>

            {/* Right column: detail sections */}
            <div className="divide-y divide-border md:col-span-5">
              {/* Classification */}
              <ReportRow
                icon={<Tag className="h-4 w-4 text-amber-400" />}
                label="Classification"
              >
                <span className="inline-flex items-center rounded-md bg-amber-500/10 px-2.5 py-0.5 text-sm font-semibold text-amber-400">
                  Credential Harvesting
                </span>
              </ReportRow>

              {/* Evidence */}
              <ReportRow
                icon={<Search className="h-4 w-4 text-sky-400" />}
                label="Evidence"
              >
                <ul className="space-y-1.5 text-sm text-muted-foreground">
                  <EvidenceItem text="Domain mimics a major bank using character substitution (homograph)" />
                  <EvidenceItem text="URL contains /verify path with credential-capture parameters" />
                  <EvidenceItem text="Domain registered 3 days ago on a free TLD" />
                  <EvidenceItem text="No valid TLS certificate chain detected" />
                  <EvidenceItem text="High Shannon entropy in subdomain (5.2 bits/char)" />
                </ul>
              </ReportRow>

              {/* Attack Strategy / Inference */}
              <ReportRow
                icon={<Brain className="h-4 w-4 text-purple-400" />}
                label="Attack Strategy"
                sublabel="Inference"
              >
                <p className="text-sm leading-relaxed text-muted-foreground">
                  This URL appears designed to impersonate a legitimate bank login page. 
                  The attacker likely distributes it via email or SMS, urging the target to
                  &quot;verify&quot; their account. Credentials entered on the page would be
                  captured by the attacker rather than the actual bank.
                </p>
              </ReportRow>

              {/* Recommendations */}
              <ReportRow
                icon={<ClipboardCheck className="h-4 w-4 text-emerald-400" />}
                label="Recommendations"
              >
                <ul className="space-y-1.5 text-sm text-muted-foreground">
                  <RecommendationItem text="Do not open this URL or enter any credentials." />
                  <RecommendationItem text="If you already entered credentials, change your bank password immediately and enable MFA." />
                  <RecommendationItem text="Report the URL to your bank's phishing team and to PhishTank." />
                  <RecommendationItem text="Warn colleagues or family members who may have received the same link." />
                </ul>
              </ReportRow>

              {/* Limitations */}
              <ReportRow
                icon={<AlertTriangle className="h-4 w-4 text-orange-400" />}
                label="Limitations"
              >
                <p className="text-sm leading-relaxed text-orange-300/80">
                  This analysis is based on static URL and domain indicators. The destination
                  page was not opened or crawled. Results are probabilistic indicators and do
                  not constitute a guarantee of malicious or safe status. Always verify with
                  your organisation&apos;s security team for critical decisions.
                </p>
              </ReportRow>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}

/* ── Helper components ─────────────────────────────────────────────── */

function ReportRow({
  icon,
  label,
  sublabel,
  children,
}: {
  icon: React.ReactNode;
  label: string;
  sublabel?: string;
  children: React.ReactNode;
}) {
  return (
    <div className="px-6 py-5">
      <div className="mb-2 flex items-center gap-2">
        {icon}
        <h4 className="text-xs font-semibold uppercase tracking-widest text-muted-foreground">
          {label}
          {sublabel && (
            <span className="ml-1 font-normal italic">({sublabel})</span>
          )}
        </h4>
      </div>
      {children}
    </div>
  );
}

function EvidenceItem({ text }: { text: string }) {
  return (
    <li className="flex items-start gap-2">
      <span className="mt-1.5 block h-1.5 w-1.5 flex-shrink-0 rounded-full bg-red-400" />
      {text}
    </li>
  );
}

function RecommendationItem({ text }: { text: string }) {
  return (
    <li className="flex items-start gap-2">
      <span className="mt-1.5 block h-1.5 w-1.5 flex-shrink-0 rounded-full bg-emerald-400" />
      {text}
    </li>
  );
}
