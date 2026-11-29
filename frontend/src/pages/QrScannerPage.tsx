import { useEffect, useRef, useState } from "react";
import {
  Eye,
  EyeOff,
  FileImage,
  Info,
  Loader2,
  QrCode,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  Upload,
} from "lucide-react";
import { api } from "../api/client";
import type { QrAnalysisResponse, QrPayloadCategory } from "../types/api";
import { PhishingDnaReportView } from "../components/PhishingDnaReportView";
import { ErrorBanner, RiskBadge } from "../components/RiskBadge";

const MAX_QR_BYTES = 5 * 1024 * 1024;
const PNG_MAGIC = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];
const JPEG_MAGIC = [0xff, 0xd8, 0xff];

const CATEGORY_LABELS: Record<QrPayloadCategory, string> = {
  http_url: "HTTP / HTTPS URL",
  dangerous_uri: "Dangerous URI Scheme",
  upi_payment: "UPI Payment URI",
  wifi_config: "WiFi Configuration",
  vcard: "vCard Contact",
  mailto: "Email / mailto URI",
  telephone: "Telephone URI",
  other_uri: "Other URI Scheme",
  plain_text: "Plain Text",
  malformed_url: "Malformed URL",
};

interface QrScannerPageProps {
  onOpenIncident: (incidentId: string) => void;
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function maskWifiPassword(payload: string): string {
  return payload.replace(/(;P:)([^;]*)(;)/i, "$1••••••••$3");
}

async function detectImageMagic(file: File): Promise<"png" | "jpeg" | null> {
  if (typeof file.slice !== "function") {
    return file.type === "image/png" ? "png" : file.type === "image/jpeg" ? "jpeg" : null;
  }
  const buffer = await file.slice(0, 8).arrayBuffer();
  const bytes = new Uint8Array(buffer);
  if (bytes.length >= PNG_MAGIC.length && PNG_MAGIC.every((b, idx) => bytes[idx] === b)) {
    return "png";
  }
  if (bytes.length >= JPEG_MAGIC.length && JPEG_MAGIC.every((b, idx) => bytes[idx] === b)) {
    return "jpeg";
  }
  return null;
}

function isValidQrResponse(data: unknown): data is QrAnalysisResponse {
  if (!data || typeof data !== "object") return false;
  const obj = data as Partial<QrAnalysisResponse>;
  return (
    typeof obj.image_format === "string" &&
    (obj.payload_type === "url" || obj.payload_type === "text") &&
    typeof obj.decoded_payload === "string" &&
    Boolean(obj.report && typeof obj.report.incident_id === "string")
  );
}

function getPostureBanner(classification: string): {
  label: string;
  tone: string;
} {
  switch (classification) {
    case "likely_phishing":
      return {
        label: "HIGH RISK — Likely Phishing or Dangerous Payload",
        tone: "border-rose-500/40 bg-rose-950/30 text-rose-200",
      };
    case "suspicious":
      return {
        label: "SUSPICIOUS — Static Indicators Warrant Caution",
        tone: "border-amber-500/40 bg-amber-950/30 text-amber-200",
      };
    case "low_risk_or_benign":
      return {
        label: "LOW RISK (Static Only) — No Malicious Indicators Observed",
        tone: "border-emerald-500/40 bg-emerald-950/25 text-emerald-200",
      };
    default:
      return {
        label: "INCONCLUSIVE / NON-URL — Verify Source Before Acting",
        tone: "border-slate-700 bg-slate-900/80 text-slate-200",
      };
  }
}

export function QrScannerPage({ onOpenIncident }: QrScannerPageProps) {
  const [file, setFile] = useState<File | null>(null);
  const [previewUrl, setPreviewUrl] = useState<string | null>(null);
  const [dragActive, setDragActive] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<QrAnalysisResponse | null>(null);
  const [revealSensitive, setRevealSensitive] = useState(false);

  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const inFlightRef = useRef(false);
  const requestSeqRef = useRef(0);

  useEffect(() => {
    if (!file) {
      setPreviewUrl(null);
      return;
    }
    if (typeof URL.createObjectURL !== "function") {
      setPreviewUrl(null);
      return;
    }
    const objectUrl = URL.createObjectURL(file);
    setPreviewUrl(objectUrl);
    return () => {
      if (typeof URL.revokeObjectURL === "function") {
        URL.revokeObjectURL(objectUrl);
      }
    };
  }, [file]);

  const validateAndSelectFile = async (candidate: File | null) => {
    requestSeqRef.current += 1;
    setResult(null);
    setError(null);
    setRevealSensitive(false);

    if (!candidate) {
      setFile(null);
      return;
    }

    if (candidate.size === 0) {
      setFile(null);
      setError("The selected file is empty (0 bytes). Please choose a valid PNG or JPEG QR image.");
      return;
    }

    if (candidate.size > MAX_QR_BYTES) {
      setFile(null);
      setError(
        `File '${candidate.name}' (${formatBytes(candidate.size)}) exceeds the 5 MB maximum upload limit.`
      );
      return;
    }

    const detectedMagic = await detectImageMagic(candidate);
    if (!detectedMagic) {
      setFile(null);
      setError(
        "Unsupported or invalid file format. Only valid PNG and JPEG/JPG images are accepted."
      );
      return;
    }

    setFile(candidate);
  };

  const handleFileInputChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const selected = e.target.files?.[0] || null;
    void validateAndSelectFile(selected);
    e.target.value = "";
  };

  const handleDrop = (e: React.DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    e.stopPropagation();
    setDragActive(false);
    if (loading) return;
    const dropped = e.dataTransfer.files?.[0] || null;
    void validateAndSelectFile(dropped);
  };

  const handleReset = () => {
    if (loading) return;
    requestSeqRef.current += 1;
    setFile(null);
    setResult(null);
    setError(null);
    setRevealSensitive(false);
    if (fileInputRef.current) {
      fileInputRef.current.value = "";
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (loading || inFlightRef.current) return;
    if (!file) {
      setError("Select or drop a PNG or JPEG image containing a QR code.");
      return;
    }

    const seq = ++requestSeqRef.current;
    inFlightRef.current = true;
    setLoading(true);
    setError(null);
    setResult(null);

    try {
      const res = await api.analyzeQr(file);
      if (seq !== requestSeqRef.current) return;
      if (!isValidQrResponse(res)) {
        throw new Error("Received an invalid response format from the QR analysis endpoint.");
      }
      setResult(res);
    } catch (err) {
      if (seq !== requestSeqRef.current) return;
      setError(err instanceof Error ? err.message : "QR analysis failed.");
    } finally {
      inFlightRef.current = false;
      setLoading(false);
    }
  };

  const isWifiPayload = result?.payload_category === "wifi_config";
  const displayedPayload =
    result && isWifiPayload && !revealSensitive
      ? maskWifiPassword(result.decoded_payload)
      : result?.decoded_payload || "";

  const posture = result ? getPostureBanner(result.report.threat_classification) : null;

  return (
    <div className="space-y-6">
      <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-6">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div>
            <div className="flex items-center gap-2">
              <QrCode className="h-5 w-5 text-cyan-400" />
              <h2 className="text-lg font-bold text-slate-100">QR Code Scanner</h2>
            </div>
            <p className="mt-1 text-xs text-slate-400">
              Upload or drop a PNG/JPEG QR code image (up to 5 MB). Payloads are decoded statically
              without visiting or executing destinations.
            </p>
          </div>
          {(file || result || error) && (
            <button
              type="button"
              onClick={handleReset}
              disabled={loading}
              className="inline-flex items-center gap-1.5 rounded-xl border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-200 hover:border-cyan-500/60 hover:text-cyan-300 disabled:opacity-50 transition"
            >
              <RotateCcw className="h-3.5 w-3.5" />
              Reset Scanner
            </button>
          )}
        </div>

        <form onSubmit={handleSubmit} className="mt-5 space-y-4">
          <div
            role="button"
            tabIndex={0}
            aria-label="Upload QR code image by clicking or dragging and dropping"
            onClick={() => !loading && fileInputRef.current?.click()}
            onKeyDown={(e) => {
              if (!loading && (e.key === "Enter" || e.key === " ")) {
                e.preventDefault();
                fileInputRef.current?.click();
              }
            }}
            onDragEnter={(e) => {
              e.preventDefault();
              e.stopPropagation();
              if (!loading) setDragActive(true);
            }}
            onDragOver={(e) => {
              e.preventDefault();
              e.stopPropagation();
              if (!loading) setDragActive(true);
            }}
            onDragLeave={(e) => {
              e.preventDefault();
              e.stopPropagation();
              setDragActive(false);
            }}
            onDrop={handleDrop}
            className={`flex cursor-pointer flex-col items-center justify-center rounded-2xl border-2 border-dashed px-6 py-8 text-center transition focus:outline-none focus:ring-2 focus:ring-cyan-500/60 ${
              dragActive
                ? "border-cyan-400 bg-cyan-500/10"
                : "border-slate-700 bg-slate-950/70 hover:border-cyan-500/70"
            } ${loading ? "opacity-60 cursor-not-allowed" : ""}`}
          >
            <Upload className="h-8 w-8 text-cyan-400" />
            <p className="mt-2 text-sm font-medium text-slate-200">
              {dragActive
                ? "Drop QR image here"
                : "Drag & drop a QR image here, or click to browse"}
            </p>
            <p className="mt-1 text-xs text-slate-400">
              Accepted formats: PNG, JPEG/JPG • Max size: 5 MB
            </p>
            <input
              ref={fileInputRef}
              type="file"
              accept="image/png,image/jpeg,.png,.jpg,.jpeg"
              aria-label="QR code image file"
              onChange={handleFileInputChange}
              className="hidden"
            />
          </div>

          {file && (
            <div className="flex flex-wrap items-center justify-between gap-4 rounded-xl border border-slate-800 bg-slate-950/80 p-4">
              <div className="flex items-center gap-4 min-w-0">
                {previewUrl ? (
                  <img
                    src={previewUrl}
                    alt={`Preview of ${file.name}`}
                    className="h-20 w-20 rounded-lg border border-slate-700 bg-white object-contain p-1"
                  />
                ) : (
                  <div className="flex h-20 w-20 items-center justify-center rounded-lg border border-slate-700 bg-slate-900 text-slate-400">
                    <FileImage className="h-8 w-8" />
                  </div>
                )}
                <div className="min-w-0">
                  <div className="truncate text-sm font-semibold text-slate-100">{file.name}</div>
                  <div className="mt-1 text-xs text-slate-400">
                    Size: <span className="text-slate-200">{formatBytes(file.size)}</span>
                    {file.type && (
                      <>
                        {" "}
                        • Type: <span className="text-slate-200">{file.type}</span>
                      </>
                    )}
                  </div>
                </div>
              </div>

              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => !loading && fileInputRef.current?.click()}
                  disabled={loading}
                  className="rounded-lg border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-200 hover:border-cyan-500/60 disabled:opacity-50 transition"
                >
                  Replace
                </button>
                <button
                  type="button"
                  onClick={handleReset}
                  disabled={loading}
                  className="inline-flex items-center gap-1 rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-1.5 text-xs font-medium text-rose-300 hover:bg-rose-500/20 disabled:opacity-50 transition"
                >
                  <Trash2 className="h-3.5 w-3.5" />
                  Remove
                </button>
              </div>
            </div>
          )}

          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-2 text-xs text-slate-400">
              <Info className="h-4 w-4 text-cyan-400 shrink-0" />
              <span>
                Static QR inspection decodes payloads locally without visiting destinations and
                does not guarantee the safety of a destination.
              </span>
            </div>

            <button
              type="submit"
              disabled={loading || !file}
              className="inline-flex items-center justify-center gap-2 rounded-xl bg-cyan-500 px-6 py-2.5 text-sm font-semibold text-slate-950 hover:bg-cyan-400 disabled:opacity-50 transition"
            >
              {loading && <Loader2 className="h-4 w-4 animate-spin" />}
              {loading ? "Scanning QR..." : "Scan QR"}
            </button>
          </div>
        </form>
      </div>

      <ErrorBanner message={error} />

      {!loading && !result && !error && !file && (
        <div className="rounded-2xl border border-slate-800 bg-slate-900/50 p-6 text-xs text-slate-400">
          Select a PNG or JPEG QR code image above to preview it and run static PhishingDNA
          inspection.
        </div>
      )}

      {result && (
        <div className="space-y-6">
          {posture && (
            <div
              className={`flex flex-wrap items-center justify-between gap-3 rounded-2xl border px-5 py-3.5 text-xs font-semibold ${posture.tone}`}
            >
              <div className="flex items-center gap-2">
                {result.report.threat_classification === "low_risk_or_benign" ? (
                  <ShieldCheck className="h-4 w-4 shrink-0" />
                ) : (
                  <ShieldAlert className="h-4 w-4 shrink-0" />
                )}
                <span>{posture.label}</span>
              </div>
              <button
                type="button"
                onClick={handleReset}
                className="inline-flex items-center gap-1.5 rounded-lg border border-current/30 bg-slate-950/50 px-3 py-1 text-xs font-medium hover:bg-slate-950/80 transition"
              >
                <RotateCcw className="h-3.5 w-3.5" />
                Scan Another QR Code
              </button>
            </div>
          )}

          {/* Scan Summary */}
          <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-5">
            <div className="flex flex-col gap-5 sm:flex-row sm:items-start">
              {previewUrl && (
                <img
                  src={previewUrl}
                  alt="Scanned QR code"
                  className="h-28 w-28 shrink-0 rounded-xl border border-slate-700 bg-white object-contain p-1.5"
                />
              )}
              <div className="flex-1 min-w-0 space-y-3 text-xs">
                <div className="flex flex-wrap items-center gap-3 text-slate-400">
                  <span>
                    Incident ID:{" "}
                    <strong className="font-mono text-cyan-400">
                      {result.report.incident_id}
                    </strong>
                  </span>
                  <span>
                    Format:{" "}
                    <strong className="uppercase text-slate-200">{result.image_format}</strong>
                  </span>
                  <span>
                    Payload Type:{" "}
                    <strong className="uppercase text-cyan-300">{result.payload_type}</strong>
                  </span>
                  {result.payload_category && (
                    <span className="rounded-full border border-cyan-500/30 bg-cyan-500/10 px-2.5 py-0.5 font-semibold text-cyan-300">
                      {CATEGORY_LABELS[result.payload_category] || result.payload_category}
                    </span>
                  )}
                  <RiskBadge value={result.report.severity} />
                </div>

                <div>
                  <div className="mb-1 flex items-center justify-between gap-2 text-slate-400">
                    <span>Decoded Payload (not opened or executed):</span>
                    {isWifiPayload && (
                      <button
                        type="button"
                        onClick={() => setRevealSensitive((prev) => !prev)}
                        className="inline-flex items-center gap-1 text-[11px] font-medium text-cyan-400 hover:text-cyan-300"
                      >
                        {revealSensitive ? (
                          <>
                            <EyeOff className="h-3 w-3" /> Hide credentials
                          </>
                        ) : (
                          <>
                            <Eye className="h-3 w-3" /> Reveal credentials
                          </>
                        )}
                      </button>
                    )}
                  </div>
                  <div className="rounded-lg border border-slate-800 bg-slate-950 p-3 font-mono text-slate-200 break-all">
                    {displayedPayload}
                  </div>
                </div>

                <div className="text-slate-400">
                  Brand Analysis:{" "}
                  {result.report.suspected_brand ? (
                    <strong className="text-blue-300">
                      Suspected impersonation of {result.report.suspected_brand}
                    </strong>
                  ) : (
                    <span className="text-slate-300">No brand impersonation detected.</span>
                  )}
                </div>
              </div>
            </div>
          </div>

          <PhishingDnaReportView report={result.report} onOpenIncident={onOpenIncident} />
        </div>
      )}
    </div>
  );
}
