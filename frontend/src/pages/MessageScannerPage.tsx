import { useState, useCallback, useRef } from "react";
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
  MessageSquareText,
  Eraser,
  RefreshCw,
  XCircle,
  Upload,
  FileText,
  Sparkles,
  Link2,
} from "lucide-react";
import type { RiskLevel } from "@/types/scan";
import type { MessageScannerState } from "@/types/messageScanner";
import { scanMessage, USE_MOCK_API } from "@/services";

const MAX_TXT_BYTES = 1024 * 1024; // 1 MB per PRD upload constraints

const SAMPLE_MESSAGES: { label: string; tone: "safe" | "high" | "critical"; text: string }[] = [
  {
    label: "Routine Meeting",
    tone: "safe",
    text: "Hi team, the project review is scheduled for 2:00 PM tomorrow in the main meeting room. Please bring the latest status update.",
  },
  {
    label: "OTP Pretext",
    tone: "high",
    text: "We detected unusual activity on your bank profile. Reply with your one-time password (OTP) so our security team can stop the transfer.",
  },
  {
    label: "Mailbox Threat",
    tone: "critical",
    text: "URGENT: Your mailbox will be disabled today. Confirm your password immediately at https://mailbox-security-check.example/restore to avoid losing access.",
  },
];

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

export function MessageScannerPage() {
  const [input, setInput] = useState("");
  const [fileName, setFileName] = useState<string | undefined>(undefined);
  const [fileError, setFileError] = useState<string | null>(null);
  const [state, setState] = useState<MessageScannerState>({ status: "idle" });
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const handleScan = useCallback(
    async (overrideInput?: string, overrideFileName?: string) => {
      const value = (overrideInput ?? input).trim();
      if (!value) return;

      const activeFileName = overrideInput !== undefined ? overrideFileName : fileName;
      setFileError(null);
      setState({ status: "loading", input: value, fileName: activeFileName });

      try {
        const report = await scanMessage(value);
        if (report) {
          setState({
            status: "success",
            input: value,
            fileName: activeFileName,
            report,
          });
        } else {
          setState({ status: "empty", input: value, fileName: activeFileName });
        }
      } catch (err) {
        const message =
          err instanceof Error ? err.message : "An unexpected error occurred.";
        setState({
          status: "error",
          input: value,
          fileName: activeFileName,
          message,
        });
      }
    },
    [input, fileName],
  );

  function handleClear() {
    setInput("");
    setFileName(undefined);
    setFileError(null);
    if (fileInputRef.current) {
      fileInputRef.current.value = "";
    }
    setState({ status: "idle" });
  }

  async function handleFileChange(event: React.ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0];
    if (!file) return;

    const lowerName = file.name.toLowerCase();
    const isTxtExtension = lowerName.endsWith(".txt");
    const isPlainMime = file.type === "" || file.type === "text/plain";

    if (!isTxtExtension || !isPlainMime) {
      setFileError("Only plain-text .txt files are supported for message uploads.");
      event.target.value = "";
      return;
    }

    if (file.size > MAX_TXT_BYTES) {
      setFileError("File exceeds the 1 MB maximum size limit.");
      event.target.value = "";
      return;
    }

    try {
      const content = await file.text();
      if (!content.trim()) {
        setFileError("The selected .txt file is empty.");
        event.target.value = "";
        return;
      }

      setFileError(null);
      setFileName(file.name);
      setInput(content);
      setState({ status: "idle" });
    } catch {
      setFileError("Could not read the selected .txt file.");
    }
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
            <MessageSquareText className="h-4 w-4" />
            Message Scanner
          </div>
          <h1 className="text-3xl font-bold tracking-tight sm:text-4xl">
            Analyse a Suspicious Message
          </h1>
          <p className="mt-3 text-muted-foreground">
            Paste a suspicious email, SMS, or chat message — or upload a <code className="rounded bg-muted px-1.5 py-0.5 text-xs">.txt</code> file — to inspect embedded links, social-engineering patterns, and risk indicators without opening any URLs.
          </p>
        </div>

        {/* Input area */}
        <div className="rounded-2xl border border-border bg-card p-6 shadow-lg">
          <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
            <label htmlFor="message-input" className="text-sm font-medium text-muted-foreground">
              Message text
            </label>

            <div className="flex items-center gap-2">
              {fileName && (
                <span className="inline-flex items-center gap-1.5 rounded-md border border-emerald-500/20 bg-emerald-500/10 px-2.5 py-1 text-xs text-emerald-400">
                  <FileText className="h-3.5 w-3.5" />
                  {fileName}
                </span>
              )}
              <input
                ref={fileInputRef}
                type="file"
                accept=".txt,text/plain"
                onChange={(e) => void handleFileChange(e)}
                className="hidden"
                id="message-file-upload"
                disabled={isLoading}
              />
              <button
                type="button"
                onClick={() => fileInputRef.current?.click()}
                disabled={isLoading}
                className="inline-flex items-center gap-1.5 rounded-md border border-border px-3 py-1.5 text-xs font-medium text-muted-foreground transition-colors hover:bg-accent hover:text-foreground disabled:cursor-not-allowed disabled:opacity-50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
              >
                <Upload className="h-3.5 w-3.5" />
                Upload .txt (max 1 MB)
              </button>
            </div>
          </div>

          <div className="relative">
            <textarea
              id="message-input"
              rows={6}
              value={input}
              onChange={(e) => {
                setInput(e.target.value);
                if (fileName) setFileName(undefined);
              }}
              onKeyDown={(e) => {
                if ((e.ctrlKey || e.metaKey) && e.key === "Enter") {
                  void handleScan();
                }
              }}
              placeholder="Paste suspicious email body, SMS, or chat message here..."
              className="w-full resize-y rounded-lg border border-border bg-background px-4 py-3 pr-10 text-sm leading-relaxed placeholder:text-muted-foreground/50 focus:border-emerald-500/50 focus:outline-none focus:ring-2 focus:ring-emerald-500/20"
              disabled={isLoading}
            />
            {input && !isLoading && (
              <button
                type="button"
                onClick={handleClear}
                className="absolute right-3 top-3 rounded p-1 text-muted-foreground transition-colors hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                aria-label="Clear message"
              >
                <Eraser className="h-4 w-4" />
              </button>
            )}
          </div>

          {fileError && (
            <p className="mt-2 text-xs text-red-400" role="alert">
              {fileError}
            </p>
          )}

          <div className="mt-4 flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-xs text-muted-foreground/70">Samples:</span>
              {SAMPLE_MESSAGES.map((sample) => (
                <button
                  key={sample.label}
                  type="button"
                  disabled={isLoading}
                  onClick={() => {
                    setFileName(undefined);
                    setFileError(null);
                    setInput(sample.text);
                    void handleScan(sample.text);
                  }}
                  className={`rounded-md border px-2.5 py-1 text-xs font-medium transition-colors disabled:opacity-50 ${
                    sample.tone === "safe"
                      ? "border-emerald-500/20 bg-emerald-500/10 text-emerald-400 hover:bg-emerald-500/20"
                      : sample.tone === "high"
                        ? "border-amber-500/20 bg-amber-500/10 text-amber-400 hover:bg-amber-500/20"
                        : "border-red-500/20 bg-red-500/10 text-red-400 hover:bg-red-500/20"
                  }`}
                >
                  {sample.label}
                </button>
              ))}
            </div>

            <div className="flex items-center gap-3">
              <span className="text-xs text-muted-foreground/60">
                {input.length.toLocaleString()} chars
              </span>
              <button
                type="button"
                onClick={() => void handleScan()}
                disabled={isLoading || !input.trim()}
                className="inline-flex items-center justify-center gap-2 rounded-lg bg-emerald-500 px-6 py-2.5 text-sm font-semibold text-white shadow-sm transition-colors hover:bg-emerald-600 disabled:cursor-not-allowed disabled:opacity-50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400"
              >
                {isLoading ? (
                  <>
                    <Loader2 className="h-4 w-4 animate-spin" />
                    Scanning…
                  </>
                ) : (
                  <>
                    <Search className="h-4 w-4" />
                    Scan Message
                  </>
                )}
              </button>
            </div>
          </div>

          <p className="mt-3 text-xs text-muted-foreground/60">
            {USE_MOCK_API
              ? "Demo mode — select a sample above or type \"error\" to preview the error state."
              : "Connected to deployed backend — messages are sent to /api/analyze/message and results are rendered from the backend JSON response."}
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
              Analysing message{state.fileName ? ` (${state.fileName})` : ""} for phishing indicators…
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
              onClick={() => void handleScan(state.input, state.fileName)}
              className="mt-5 inline-flex items-center gap-2 rounded-lg border border-border px-5 py-2.5 text-sm font-medium transition-colors hover:bg-accent focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
            >
              <RefreshCw className="h-4 w-4" />
              Retry
            </button>
          </div>
        )}

        {/* ── Empty state (mock mode fallback) ─────────────────────── */}
        {state.status === "empty" && (
          <div className="mt-10 rounded-2xl border border-border bg-card p-8 text-center">
            <AlertTriangle className="mx-auto h-10 w-10 text-amber-400" />
            <h3 className="mt-4 text-lg font-semibold">No Data Available</h3>
            <p className="mt-2 text-sm text-muted-foreground">
              This message is not in the demo dataset. Try one of the sample messages above.
            </p>
          </div>
        )}

        {/* ── Success state — Phishing DNA report card ─────────────── */}
        {state.status === "success" && (
          <div className="mt-10 space-y-6">
            <div className="overflow-hidden rounded-2xl border border-border bg-card shadow-xl">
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
                <div className="flex flex-wrap items-center gap-2">
                  {state.report.scanId && (
                    <span className="rounded-md bg-muted/60 px-2.5 py-1 font-mono text-xs text-muted-foreground">
                      {state.report.scanId}
                    </span>
                  )}
                  <span className="inline-flex items-center gap-1.5 rounded-md bg-emerald-500/10 px-3 py-1 text-xs font-medium text-emerald-400">
                    <MessageSquareText className="h-3 w-3" />
                    Message Scan
                  </span>
                </div>
              </div>

              <div className="grid gap-0 divide-y divide-border md:grid-cols-7 md:divide-x md:divide-y-0">
                {/* Left column — score + level */}
                <div className="flex flex-col items-center justify-center gap-3 p-8 md:col-span-2">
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
                        strokeDasharray={`${(state.report.riskScore / 100) * 2 * Math.PI * 52} ${2 * Math.PI * 52}`}
                        strokeLinecap="round"
                        className={riskRingClass(state.report.riskLevel)}
                      />
                    </svg>
                    <span className="absolute text-2xl font-bold">
                      {state.report.isInconclusive && state.report.riskScore === 0 ? (
                        <span className="text-lg text-muted-foreground">N/A</span>
                      ) : (
                        <>
                          {state.report.riskScore}
                          <span className="text-sm font-normal text-muted-foreground">/100</span>
                        </>
                      )}
                    </span>
                  </div>
                  <div className="flex items-center gap-2">
                    <Gauge className="h-4 w-4" />
                    <span className={`text-sm font-semibold ${riskTextClass(state.report.riskLevel)}`}>
                      Risk Score
                    </span>
                  </div>

                  <div
                    className={`mt-2 rounded-lg border px-4 py-2 text-center ${riskBadgeClasses(state.report.riskLevel)}`}
                  >
                    <span className="text-xs font-medium uppercase tracking-wide text-muted-foreground">
                      Risk Level
                    </span>
                    <p className={`mt-0.5 text-lg font-bold ${riskTextClass(state.report.riskLevel)}`}>
                      {state.report.isInconclusive && state.report.rawRiskLevel
                        ? state.report.rawRiskLevel
                        : state.report.riskLevel}
                    </p>
                  </div>
                </div>

                {/* Right column — detail rows */}
                <div className="divide-y divide-border md:col-span-5">
                  {/* Scanned Message Snippet */}
                  <ReportRow
                    icon={<MessageSquareText className="h-4 w-4 text-emerald-400" />}
                    label="Submitted Message"
                  >
                    <pre className="max-h-36 overflow-y-auto rounded-lg bg-muted/50 p-3 font-mono text-xs whitespace-pre-wrap break-words text-muted-foreground">
                      {state.report.scannedInput || state.input}
                    </pre>
                  </ReportRow>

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
                    {state.report.evidence.length > 0 ? (
                      <ul className="space-y-1.5 text-sm text-muted-foreground">
                        {state.report.evidence.map((e, idx) => (
                          <li key={`${idx}-${e}`} className="flex items-start gap-2">
                            <span
                              className={`mt-1.5 block h-1.5 w-1.5 flex-shrink-0 rounded-full ${dotClass(state.report.riskLevel)}`}
                            />
                            {e}
                          </li>
                        ))}
                      </ul>
                    ) : (
                      <p className="text-sm text-muted-foreground">
                        No suspicious indicators were returned in the evidence list.
                      </p>
                    )}
                  </ReportRow>

                  {/* Optional backend-returned ML & linguistic features */}
                  {state.report.messageDetails && (
                    <ReportRow
                      icon={<Sparkles className="h-4 w-4 text-violet-400" />}
                      label="Message Signals"
                    >
                      <div className="space-y-3 text-sm">
                        {(state.report.messageDetails.modelPrediction !== undefined ||
                          state.report.messageDetails.modelConfidence !== undefined) && (
                          <div className="flex flex-wrap items-center gap-2">
                            {state.report.messageDetails.modelPrediction && (
                              <span className="rounded-md border border-border bg-muted/50 px-2.5 py-1 text-xs font-medium text-foreground">
                                Model: {state.report.messageDetails.modelPrediction}
                              </span>
                            )}
                            {state.report.messageDetails.modelConfidence !== undefined && (
                              <span className="rounded-md border border-border bg-muted/50 px-2.5 py-1 text-xs text-muted-foreground">
                                Confidence: {Math.round(state.report.messageDetails.modelConfidence * 100)}%
                              </span>
                            )}
                            {state.report.messageDetails.modelVersion && (
                              <span className="rounded-md bg-muted/40 px-2 py-1 font-mono text-xs text-muted-foreground">
                                {state.report.messageDetails.modelVersion}
                              </span>
                            )}
                          </div>
                        )}

                        {state.report.messageDetails.features && (
                          <div className="flex flex-wrap gap-2">
                            <SignalBadge
                              label="Urgency"
                              active={Boolean(state.report.messageDetails.features.urgency_detected)}
                            />
                            <SignalBadge
                              label="Credential Request"
                              active={Boolean(
                                state.report.messageDetails.features.credential_request_detected,
                              )}
                            />
                            <SignalBadge
                              label="Financial Request"
                              active={Boolean(
                                state.report.messageDetails.features.financial_request_detected,
                              )}
                            />
                          </div>
                        )}

                        {state.report.messageDetails.features?.suspicious_phrases &&
                          state.report.messageDetails.features.suspicious_phrases.length > 0 && (
                            <div>
                              <p className="mb-1 text-xs font-medium text-muted-foreground">
                                Flagged Phrases
                              </p>
                              <div className="flex flex-wrap gap-1.5">
                                {state.report.messageDetails.features.suspicious_phrases.map(
                                  (phrase, idx) => (
                                    <code
                                      key={`${idx}-${phrase}`}
                                      className="rounded bg-amber-500/10 px-2 py-0.5 text-xs text-amber-300"
                                    >
                                      {phrase}
                                    </code>
                                  ),
                                )}
                              </div>
                            </div>
                          )}

                        {state.report.messageDetails.features?.embedded_urls &&
                          state.report.messageDetails.features.embedded_urls.length > 0 && (
                            <div>
                              <p className="mb-1 flex items-center gap-1.5 text-xs font-medium text-muted-foreground">
                                <Link2 className="h-3.5 w-3.5 text-sky-400" />
                                Extracted URLs (plain text only — not clickable)
                              </p>
                              <ul className="space-y-1">
                                {state.report.messageDetails.features.embedded_urls.map(
                                  (url, idx) => (
                                    <li
                                      key={`${idx}-${url}`}
                                      className="rounded bg-muted/50 px-2.5 py-1 font-mono text-xs break-all text-foreground select-all"
                                    >
                                      {url}
                                    </li>
                                  ),
                                )}
                              </ul>
                            </div>
                          )}
                      </div>
                    </ReportRow>
                  )}

                  {/* Attack Strategy */}
                  <ReportRow
                    icon={<Brain className="h-4 w-4 text-purple-400" />}
                    label="Attack Strategy"
                    sublabel="Inference"
                  >
                    <p className="text-sm leading-relaxed text-muted-foreground">
                      {state.report.attackStrategy}
                    </p>
                  </ReportRow>

                  {/* Recommendations */}
                  <ReportRow
                    icon={<ClipboardCheck className="h-4 w-4 text-emerald-400" />}
                    label="Recommendations"
                  >
                    {state.report.recommendations.length > 0 ? (
                      <ul className="space-y-1.5 text-sm text-muted-foreground">
                        {state.report.recommendations.map((r, idx) => (
                          <li key={`${idx}-${r}`} className="flex items-start gap-2">
                            <span className="mt-1.5 block h-1.5 w-1.5 flex-shrink-0 rounded-full bg-emerald-400" />
                            {r}
                          </li>
                        ))}
                      </ul>
                    ) : (
                      <p className="text-sm text-muted-foreground">
                        No recommendations were returned by the backend.
                      </p>
                    )}
                  </ReportRow>

                  {/* Limitations */}
                  <ReportRow
                    icon={<AlertTriangle className="h-4 w-4 text-orange-400" />}
                    label="Limitations"
                  >
                    <p className="text-sm leading-relaxed text-orange-300/80">
                      {state.report.limitations}
                    </p>
                  </ReportRow>
                </div>
              </div>
            </div>
          </div>
        )}
      </main>
    </div>
  );
}

/* ── Helpers ───────────────────────────────────────────────────────── */

function SignalBadge({ label, active }: { label: string; active: boolean }) {
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1 text-xs font-medium ${
        active
          ? "border-red-500/30 bg-red-500/10 text-red-400"
          : "border-border bg-muted/40 text-muted-foreground"
      }`}
    >
      <span
        className={`h-1.5 w-1.5 rounded-full ${active ? "bg-red-400" : "bg-muted-foreground/50"}`}
      />
      {label}: {active ? "Detected" : "Not detected"}
    </span>
  );
}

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
