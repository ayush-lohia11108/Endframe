import { useState } from "react";
import { Link } from "react-router-dom";
import {
  ArrowLeft,
  Shield,
  Search,
  ShieldCheck,
  ShieldAlert,
  Gauge,
  Tag,
  Brain,
  ClipboardCheck,
  AlertTriangle,
  Loader2,
  Link2,
  Eraser,
} from "lucide-react";

/* ── Hardcoded demo results ────────────────────────────────────────── */

interface ScanResult {
  riskScore: number;
  riskLevel: "Safe" | "Low Risk" | "Medium Risk" | "High Risk" | "Critical";
  classification: string;
  evidence: string[];
  attackStrategy: string;
  recommendations: string[];
  limitations: string;
}

const DEMO_RESULTS: Record<string, ScanResult> = {
  "paypal@support-helpdesk.com": {
    riskScore: 12,
    riskLevel: "Safe",
    classification: "Legitimate Pattern",
    evidence: [
      "Domain 'support-helpdesk.com' does not mimic any known brand via homograph or typosquatting",
      "No suspicious path parameters or credential-capture indicators detected",
      "Sender address format follows standard corporate conventions",
      "No URL shorteners or redirect chains present",
    ],
    attackStrategy:
      "No attack strategy detected. The address follows a conventional support-email pattern and does not exhibit indicators associated with phishing campaigns.",
    recommendations: [
      "This address does not raise any immediate red flags based on static analysis.",
      "As always, verify the sender independently if the message requests sensitive information.",
      "Check the full email headers if you want additional confirmation of origin.",
    ],
    limitations:
      "This analysis is based on static pattern matching and domain inspection only. The address was not verified against a live mail server. A clean result does not guarantee the sender is trustworthy — always apply caution with unexpected requests.",
  },
  "paypa1@support-helpdesk.com": {
    riskScore: 91,
    riskLevel: "Critical",
    classification: "Credential Harvesting — Brand Impersonation",
    evidence: [
      "Sender uses 'paypa1' — the letter 'l' replaced with digit '1' to mimic 'paypal' (homograph substitution)",
      "Domain 'support-helpdesk.com' is not an official PayPal domain (paypal.com)",
      "Pattern matches known PayPal phishing campaigns using lookalike sender addresses",
      "The combination of brand impersonation + generic support domain is a high-confidence phishing indicator",
      "No SPF/DKIM alignment expected for this non-PayPal domain",
    ],
    attackStrategy:
      "The attacker is impersonating PayPal by substituting the letter 'l' with the digit '1' in the sender name, hoping recipients will not notice the difference at a glance. Messages from this address likely contain urgent language prompting the target to click a link and enter their PayPal credentials on a fake login page controlled by the attacker.",
    recommendations: [
      "Do not click any links or download attachments from this sender.",
      "Do not reply or provide any personal or financial information.",
      "If you've already interacted with a message from this address, change your PayPal password immediately and enable two-factor authentication.",
      "Report this address to PayPal at phishing@paypal.com and mark it as phishing in your email client.",
      "Warn others in your organization who may have received the same message.",
    ],
    limitations:
      "This analysis is based on static sender-address inspection and pattern matching. The actual email content was not analysed. Results are strong indicators but not definitive proof of malicious intent. Consult your security team for critical decisions.",
  },
};

/* ── Risk-level styling helpers ────────────────────────────────────── */

function riskColor(level: ScanResult["riskLevel"]): string {
  switch (level) {
    case "Safe":
      return "emerald";
    case "Low Risk":
      return "sky";
    case "Medium Risk":
      return "amber";
    case "High Risk":
      return "red";
    case "Critical":
      return "red";
  }
}

function riskRingClass(level: ScanResult["riskLevel"]): string {
  const c = riskColor(level);
  return c === "emerald" ? "text-emerald-500" : c === "sky" ? "text-sky-500" : c === "amber" ? "text-amber-500" : "text-red-500";
}

function riskBadgeClasses(level: ScanResult["riskLevel"]): string {
  const c = riskColor(level);
  if (c === "emerald") return "border-emerald-500/20 bg-emerald-500/10 text-emerald-400";
  if (c === "sky") return "border-sky-500/20 bg-sky-500/10 text-sky-400";
  if (c === "amber") return "border-amber-500/20 bg-amber-500/10 text-amber-400";
  return "border-red-500/20 bg-red-500/10 text-red-400";
}

function riskTextClass(level: ScanResult["riskLevel"]): string {
  const c = riskColor(level);
  if (c === "emerald") return "text-emerald-400";
  if (c === "sky") return "text-sky-400";
  if (c === "amber") return "text-amber-400";
  return "text-red-400";
}

function dotClass(level: ScanResult["riskLevel"]): string {
  const c = riskColor(level);
  if (c === "emerald") return "bg-emerald-400";
  if (c === "sky") return "bg-sky-400";
  if (c === "amber") return "bg-amber-400";
  return "bg-red-400";
}

/* ── Page component ────────────────────────────────────────────────── */

export function UrlScannerPage() {
  const [input, setInput] = useState("");
  const [scanning, setScanning] = useState(false);
  const [result, setResult] = useState<ScanResult | null>(null);
  const [scannedInput, setScannedInput] = useState("");
  const [notFound, setNotFound] = useState(false);

  function handleScan() {
    const trimmed = input.trim().toLowerCase();
    if (!trimmed) return;

    setScanning(true);
    setResult(null);
    setNotFound(false);
    setScannedInput(trimmed);

    // Simulate network delay
    setTimeout(() => {
      const match = DEMO_RESULTS[trimmed];
      if (match) {
        setResult(match);
      } else {
        setNotFound(true);
      }
      setScanning(false);
    }, 1200);
  }

  function handleClear() {
    setInput("");
    setResult(null);
    setNotFound(false);
    setScannedInput("");
  }

  return (
    <div className="dark min-h-screen bg-background text-foreground">
      {/* Top bar */}
      <header className="sticky top-0 z-50 border-b border-border/40 bg-background/80 backdrop-blur-lg">
        <div className="mx-auto flex max-w-7xl items-center justify-between px-4 py-3 sm:px-6 lg:px-8">
          <Link to="/" className="flex items-center gap-2.5 transition-opacity hover:opacity-80">
            <Shield className="h-7 w-7 text-emerald-400" />
            <span className="text-lg font-bold tracking-tight">PhishGuard AI</span>
          </Link>
          <Link
            to="/dashboard"
            className="inline-flex items-center gap-2 rounded-md px-3 py-2 text-sm font-medium text-muted-foreground transition-colors hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
          >
            <ArrowLeft className="h-4 w-4" />
            Dashboard
          </Link>
        </div>
      </header>

      <main className="mx-auto max-w-4xl px-4 py-12 sm:px-6 sm:py-16 lg:px-8">
        {/* Title */}
        <div className="mb-10 text-center">
          <div className="mb-4 inline-flex items-center gap-2 rounded-full border border-emerald-500/20 bg-emerald-500/10 px-4 py-1.5 text-sm font-medium text-emerald-400">
            <Link2 className="h-4 w-4" />
            URL Scanner
          </div>
          <h1 className="text-3xl font-bold tracking-tight sm:text-4xl">
            Analyse a Suspicious URL
          </h1>
          <p className="mt-3 text-muted-foreground">
            Paste a URL or email address below — PhishGuard will inspect it without ever opening the link.
          </p>
        </div>

        {/* Input area */}
        <div className="rounded-2xl border border-border bg-card p-6 shadow-lg">
          <label htmlFor="url-input" className="mb-2 block text-sm font-medium text-muted-foreground">
            URL or email address
          </label>
          <div className="flex flex-col gap-3 sm:flex-row">
            <div className="relative flex-1">
              <input
                id="url-input"
                type="text"
                value={input}
                onChange={(e) => setInput(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === "Enter") handleScan();
                }}
                placeholder="e.g. paypal@support-helpdesk.com"
                className="w-full rounded-lg border border-border bg-background px-4 py-3 text-sm placeholder:text-muted-foreground/50 focus:border-emerald-500/50 focus:outline-none focus:ring-2 focus:ring-emerald-500/20"
                disabled={scanning}
              />
              {input && !scanning && (
                <button
                  type="button"
                  onClick={handleClear}
                  className="absolute right-3 top-1/2 -translate-y-1/2 rounded p-1 text-muted-foreground transition-colors hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                  aria-label="Clear input"
                >
                  <Eraser className="h-4 w-4" />
                </button>
              )}
            </div>
            <button
              type="button"
              onClick={handleScan}
              disabled={scanning || !input.trim()}
              className="inline-flex items-center justify-center gap-2 rounded-lg bg-emerald-500 px-6 py-3 text-sm font-semibold text-white shadow-sm transition-colors hover:bg-emerald-600 disabled:cursor-not-allowed disabled:opacity-50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400"
            >
              {scanning ? (
                <>
                  <Loader2 className="h-4 w-4 animate-spin" />
                  Scanning…
                </>
              ) : (
                <>
                  <Search className="h-4 w-4" />
                  Scan
                </>
              )}
            </button>
          </div>

          <p className="mt-3 text-xs text-muted-foreground/60">
            Demo mode — try <code className="rounded bg-muted px-1.5 py-0.5 text-emerald-400">paypal@support-helpdesk.com</code> (safe) or{" "}
            <code className="rounded bg-muted px-1.5 py-0.5 text-red-400">paypa1@support-helpdesk.com</code> (malicious).
          </p>
        </div>

        {/* Loading state */}
        {scanning && (
          <div className="mt-10 flex flex-col items-center gap-4 py-12">
            <div className="relative">
              <div className="h-16 w-16 rounded-full border-4 border-muted" />
              <div className="absolute inset-0 h-16 w-16 animate-spin rounded-full border-4 border-transparent border-t-emerald-500" />
            </div>
            <p className="text-sm text-muted-foreground">Analysing <span className="font-mono text-foreground">{scannedInput}</span>…</p>
          </div>
        )}

        {/* Not found */}
        {notFound && !scanning && (
          <div className="mt-10 rounded-2xl border border-border bg-card p-8 text-center">
            <AlertTriangle className="mx-auto h-10 w-10 text-amber-400" />
            <h3 className="mt-4 text-lg font-semibold">No Demo Data Available</h3>
            <p className="mt-2 text-sm text-muted-foreground">
              <span className="font-mono text-foreground">{scannedInput}</span> is not in the demo dataset.
              Try one of the sample inputs above.
            </p>
            <p className="mt-1 text-xs text-muted-foreground/60">
              Live backend analysis will be available in the next milestone.
            </p>
          </div>
        )}

        {/* Result card */}
        {result && !scanning && (
          <div className="mt-10 overflow-hidden rounded-2xl border border-border bg-card shadow-xl">
            {/* Header */}
            <div className={`flex flex-wrap items-center justify-between gap-3 border-b border-border px-6 py-4 ${
              result.riskLevel === "Safe" ? "bg-emerald-500/5" : "bg-red-500/5"
            }`}>
              <div className="flex items-center gap-3">
                {result.riskLevel === "Safe" ? (
                  <ShieldCheck className="h-5 w-5 text-emerald-400" />
                ) : (
                  <ShieldAlert className="h-5 w-5 text-red-400" />
                )}
                <span className={`text-xs font-semibold uppercase tracking-widest ${riskTextClass(result.riskLevel)}`}>
                  Phishing DNA Report
                </span>
              </div>
              <span className="rounded-md bg-muted/60 px-3 py-1 font-mono text-xs text-muted-foreground">
                {scannedInput}
              </span>
            </div>

            <div className="grid gap-0 divide-y divide-border md:grid-cols-7 md:divide-x md:divide-y-0">
              {/* Left column — score + level */}
              <div className="flex flex-col items-center justify-center gap-3 p-8 md:col-span-2">
                <div className="relative flex h-28 w-28 items-center justify-center">
                  <svg className="h-28 w-28 -rotate-90" viewBox="0 0 120 120">
                    <circle cx="60" cy="60" r="52" fill="none" stroke="currentColor" strokeWidth="8" className="text-muted/30" />
                    <circle
                      cx="60"
                      cy="60"
                      r="52"
                      fill="none"
                      stroke="currentColor"
                      strokeWidth="8"
                      strokeDasharray={`${(result.riskScore / 100) * 2 * Math.PI * 52} ${2 * Math.PI * 52}`}
                      strokeLinecap="round"
                      className={riskRingClass(result.riskLevel)}
                    />
                  </svg>
                  <span className="absolute text-2xl font-bold">
                    {result.riskScore}<span className="text-sm font-normal text-muted-foreground">/100</span>
                  </span>
                </div>
                <div className="flex items-center gap-2">
                  <Gauge className="h-4 w-4" />
                  <span className={`text-sm font-semibold ${riskTextClass(result.riskLevel)}`}>Risk Score</span>
                </div>

                <div className={`mt-2 rounded-lg border px-4 py-2 text-center ${riskBadgeClasses(result.riskLevel)}`}>
                  <span className="text-xs font-medium uppercase tracking-wide text-muted-foreground">Risk Level</span>
                  <p className={`mt-0.5 text-lg font-bold ${riskTextClass(result.riskLevel)}`}>{result.riskLevel}</p>
                </div>
              </div>

              {/* Right column — detail rows */}
              <div className="divide-y divide-border md:col-span-5">
                {/* Classification */}
                <ReportRow icon={<Tag className="h-4 w-4 text-amber-400" />} label="Classification">
                  <span className={`inline-flex items-center rounded-md px-2.5 py-0.5 text-sm font-semibold ${
                    result.riskLevel === "Safe"
                      ? "bg-emerald-500/10 text-emerald-400"
                      : "bg-amber-500/10 text-amber-400"
                  }`}>
                    {result.classification}
                  </span>
                </ReportRow>

                {/* Evidence */}
                <ReportRow icon={<Search className="h-4 w-4 text-sky-400" />} label="Evidence">
                  <ul className="space-y-1.5 text-sm text-muted-foreground">
                    {result.evidence.map((e) => (
                      <li key={e} className="flex items-start gap-2">
                        <span className={`mt-1.5 block h-1.5 w-1.5 flex-shrink-0 rounded-full ${dotClass(result.riskLevel)}`} />
                        {e}
                      </li>
                    ))}
                  </ul>
                </ReportRow>

                {/* Attack Strategy */}
                <ReportRow icon={<Brain className="h-4 w-4 text-purple-400" />} label="Attack Strategy" sublabel="Inference">
                  <p className="text-sm leading-relaxed text-muted-foreground">{result.attackStrategy}</p>
                </ReportRow>

                {/* Recommendations */}
                <ReportRow icon={<ClipboardCheck className="h-4 w-4 text-emerald-400" />} label="Recommendations">
                  <ul className="space-y-1.5 text-sm text-muted-foreground">
                    {result.recommendations.map((r) => (
                      <li key={r} className="flex items-start gap-2">
                        <span className="mt-1.5 block h-1.5 w-1.5 flex-shrink-0 rounded-full bg-emerald-400" />
                        {r}
                      </li>
                    ))}
                  </ul>
                </ReportRow>

                {/* Limitations */}
                <ReportRow icon={<AlertTriangle className="h-4 w-4 text-orange-400" />} label="Limitations">
                  <p className="text-sm leading-relaxed text-orange-300/80">{result.limitations}</p>
                </ReportRow>
              </div>
            </div>
          </div>
        )}
      </main>
    </div>
  );
}

/* ── Helper ────────────────────────────────────────────────────────── */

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
          {sublabel && <span className="ml-1 font-normal italic">({sublabel})</span>}
        </h4>
      </div>
      {children}
    </div>
  );
}
