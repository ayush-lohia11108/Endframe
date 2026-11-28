import { useState, useCallback } from "react";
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
  RefreshCw,
  XCircle,
} from "lucide-react";
import type { ScanReport, RiskLevel } from "@/types/scan";
import { scanUrl } from "@/services";

/* ── UI state machine ──────────────────────────────────────────────── */

type ScanState =
  | { status: "idle" }
  | { status: "loading"; input: string }
  | { status: "success"; input: string; report: ScanReport }
  | { status: "empty"; input: string }
  | { status: "error"; input: string; message: string };

/* ── Risk-level styling helpers ────────────────────────────────────── */

function riskColor(level: RiskLevel): string {
  switch (level) {
    case "Safe":
      return "emerald";
    case "Low Risk":
      return "sky";
    case "Medium Risk":
      return "amber";
    case "High Risk":
    case "Critical":
      return "red";
  }
}

function riskRingClass(level: RiskLevel): string {
  const c = riskColor(level);
  return c === "emerald"
    ? "text-emerald-500"
    : c === "sky"
      ? "text-sky-500"
      : c === "amber"
        ? "text-amber-500"
        : "text-red-500";
}

function riskBadgeClasses(level: RiskLevel): string {
  const c = riskColor(level);
  if (c === "emerald") return "border-emerald-500/20 bg-emerald-500/10 text-emerald-400";
  if (c === "sky") return "border-sky-500/20 bg-sky-500/10 text-sky-400";
  if (c === "amber") return "border-amber-500/20 bg-amber-500/10 text-amber-400";
  return "border-red-500/20 bg-red-500/10 text-red-400";
}

function riskTextClass(level: RiskLevel): string {
  const c = riskColor(level);
  if (c === "emerald") return "text-emerald-400";
  if (c === "sky") return "text-sky-400";
  if (c === "amber") return "text-amber-400";
  return "text-red-400";
}

function dotClass(level: RiskLevel): string {
  const c = riskColor(level);
  if (c === "emerald") return "bg-emerald-400";
  if (c === "sky") return "bg-sky-400";
  if (c === "amber") return "bg-amber-400";
  return "bg-red-400";
}

/* ── Page component ────────────────────────────────────────────────── */

export function UrlScannerPage() {
  const [input, setInput] = useState("");
  const [state, setState] = useState<ScanState>({ status: "idle" });

  const handleScan = useCallback(
    async (overrideInput?: string) => {
      const value = (overrideInput ?? input).trim();
      if (!value) return;

      setState({ status: "loading", input: value });

      try {
        const report = await scanUrl(value);
        if (report) {
          setState({ status: "success", input: value, report });
        } else {
          setState({ status: "empty", input: value });
        }
      } catch (err) {
        const message =
          err instanceof Error ? err.message : "An unexpected error occurred.";
        setState({ status: "error", input: value, message });
      }
    },
    [input],
  );

  function handleClear() {
    setInput("");
    setState({ status: "idle" });
  }

  const isLoading = state.status === "loading";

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
                  if (e.key === "Enter") void handleScan();
                }}
                placeholder="e.g. paypal@support-helpdesk.com"
                className="w-full rounded-lg border border-border bg-background px-4 py-3 text-sm placeholder:text-muted-foreground/50 focus:border-emerald-500/50 focus:outline-none focus:ring-2 focus:ring-emerald-500/20"
                disabled={isLoading}
              />
              {input && !isLoading && (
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
              onClick={() => void handleScan()}
              disabled={isLoading || !input.trim()}
              className="inline-flex items-center justify-center gap-2 rounded-lg bg-emerald-500 px-6 py-3 text-sm font-semibold text-white shadow-sm transition-colors hover:bg-emerald-600 disabled:cursor-not-allowed disabled:opacity-50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400"
            >
              {isLoading ? (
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
            Demo mode — try{" "}
            <code className="rounded bg-muted px-1.5 py-0.5 text-emerald-400">paypal@support-helpdesk.com</code>{" "}
            (safe) or{" "}
            <code className="rounded bg-muted px-1.5 py-0.5 text-red-400">paypa1@support-helpdesk.com</code>{" "}
            (malicious). Type{" "}
            <code className="rounded bg-muted px-1.5 py-0.5 text-amber-400">error</code>{" "}
            to test the error state.
          </p>
        </div>

        {/* ── Loading state ────────────────────────────────────────── */}
        {state.status === "loading" && (
          <div className="mt-10 flex flex-col items-center gap-4 py-12">
            <div className="relative">
              <div className="h-16 w-16 rounded-full border-4 border-muted" />
              <div className="absolute inset-0 h-16 w-16 animate-spin rounded-full border-4 border-transparent border-t-emerald-500" />
            </div>
            <p className="text-sm text-muted-foreground">
              Analysing <span className="font-mono text-foreground">{state.input}</span>…
            </p>
          </div>
        )}

        {/* ── Error state (with retry) ─────────────────────────────── */}
        {state.status === "error" && (
          <div className="mt-10 rounded-2xl border border-red-500/20 bg-red-500/5 p-8 text-center">
            <XCircle className="mx-auto h-10 w-10 text-red-400" />
            <h3 className="mt-4 text-lg font-semibold">Analysis Failed</h3>
            <p className="mt-2 text-sm text-muted-foreground">{state.message}</p>
            <button
              type="button"
              onClick={() => void handleScan(state.input)}
              className="mt-5 inline-flex items-center gap-2 rounded-lg border border-border px-5 py-2.5 text-sm font-medium transition-colors hover:bg-accent focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
            >
              <RefreshCw className="h-4 w-4" />
              Retry
            </button>
          </div>
        )}

        {/* ── Empty state (no data for input) ──────────────────────── */}
        {state.status === "empty" && (
          <div className="mt-10 rounded-2xl border border-border bg-card p-8 text-center">
            <AlertTriangle className="mx-auto h-10 w-10 text-amber-400" />
            <h3 className="mt-4 text-lg font-semibold">No Data Available</h3>
            <p className="mt-2 text-sm text-muted-foreground">
              <span className="font-mono text-foreground">{state.input}</span>{" "}
              is not in the demo dataset. Try one of the sample inputs above.
            </p>
            <p className="mt-1 text-xs text-muted-foreground/60">
              Live backend analysis will be available in the next milestone.
            </p>
          </div>
        )}

        {/* ── Success state — Phishing DNA report card ─────────────── */}
        {state.status === "success" && (
          <div className="mt-10 overflow-hidden rounded-2xl border border-border bg-card shadow-xl">
            {/* Header */}
            <div
              className={`flex flex-wrap items-center justify-between gap-3 border-b border-border px-6 py-4 ${
                state.report.riskLevel === "Safe" ? "bg-emerald-500/5" : "bg-red-500/5"
              }`}
            >
              <div className="flex items-center gap-3">
                {state.report.riskLevel === "Safe" ? (
                  <ShieldCheck className="h-5 w-5 text-emerald-400" />
                ) : (
                  <ShieldAlert className="h-5 w-5 text-red-400" />
                )}
                <span
                  className={`text-xs font-semibold uppercase tracking-widest ${riskTextClass(state.report.riskLevel)}`}
                >
                  Phishing DNA Report
                </span>
              </div>
              <span className="rounded-md bg-muted/60 px-3 py-1 font-mono text-xs text-muted-foreground">
                {state.report.scannedInput}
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
                      strokeDasharray={`${(state.report.riskScore / 100) * 2 * Math.PI * 52} ${2 * Math.PI * 52}`}
                      strokeLinecap="round"
                      className={riskRingClass(state.report.riskLevel)}
                    />
                  </svg>
                  <span className="absolute text-2xl font-bold">
                    {state.report.riskScore}
                    <span className="text-sm font-normal text-muted-foreground">/100</span>
                  </span>
                </div>
                <div className="flex items-center gap-2">
                  <Gauge className="h-4 w-4" />
                  <span className={`text-sm font-semibold ${riskTextClass(state.report.riskLevel)}`}>
                    Risk Score
                  </span>
                </div>

                <div className={`mt-2 rounded-lg border px-4 py-2 text-center ${riskBadgeClasses(state.report.riskLevel)}`}>
                  <span className="text-xs font-medium uppercase tracking-wide text-muted-foreground">
                    Risk Level
                  </span>
                  <p className={`mt-0.5 text-lg font-bold ${riskTextClass(state.report.riskLevel)}`}>
                    {state.report.riskLevel}
                  </p>
                </div>
              </div>

              {/* Right column — detail rows */}
              <div className="divide-y divide-border md:col-span-5">
                {/* Classification */}
                <ReportRow icon={<Tag className="h-4 w-4 text-amber-400" />} label="Classification">
                  <span
                    className={`inline-flex items-center rounded-md px-2.5 py-0.5 text-sm font-semibold ${
                      state.report.riskLevel === "Safe"
                        ? "bg-emerald-500/10 text-emerald-400"
                        : "bg-amber-500/10 text-amber-400"
                    }`}
                  >
                    {state.report.classification}
                  </span>
                </ReportRow>

                {/* Evidence */}
                <ReportRow icon={<Search className="h-4 w-4 text-sky-400" />} label="Evidence">
                  <ul className="space-y-1.5 text-sm text-muted-foreground">
                    {state.report.evidence.map((e) => (
                      <li key={e} className="flex items-start gap-2">
                        <span className={`mt-1.5 block h-1.5 w-1.5 flex-shrink-0 rounded-full ${dotClass(state.report.riskLevel)}`} />
                        {e}
                      </li>
                    ))}
                  </ul>
                </ReportRow>

                {/* Attack Strategy */}
                <ReportRow icon={<Brain className="h-4 w-4 text-purple-400" />} label="Attack Strategy" sublabel="Inference">
                  <p className="text-sm leading-relaxed text-muted-foreground">{state.report.attackStrategy}</p>
                </ReportRow>

                {/* Recommendations */}
                <ReportRow icon={<ClipboardCheck className="h-4 w-4 text-emerald-400" />} label="Recommendations">
                  <ul className="space-y-1.5 text-sm text-muted-foreground">
                    {state.report.recommendations.map((r) => (
                      <li key={r} className="flex items-start gap-2">
                        <span className="mt-1.5 block h-1.5 w-1.5 flex-shrink-0 rounded-full bg-emerald-400" />
                        {r}
                      </li>
                    ))}
                  </ul>
                </ReportRow>

                {/* Limitations */}
                <ReportRow icon={<AlertTriangle className="h-4 w-4 text-orange-400" />} label="Limitations">
                  <p className="text-sm leading-relaxed text-orange-300/80">{state.report.limitations}</p>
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
