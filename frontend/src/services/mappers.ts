/**
 * Adapter layer: raw FastAPI response → frontend `ScanReport`.
 *
 * Keeps the `RawScanResponse` contract intact while gracefully handling
 * structured FastAPI JSON fields (e.g. EvidenceItem objects, array
 * limitations, nullable risk_score, and message classifier metadata).
 */

import type { RawScanResponse, ScanReport, RiskLevel, ScanType } from "@/types/scan";
import type {
  MessageAnalysisDetails,
  MessageExtractedFeatures,
} from "@/types/messageScanner";

const VALID_RISK_LEVELS: RiskLevel[] = [
  "Safe",
  "Low Risk",
  "Medium Risk",
  "High Risk",
  "Critical",
];

const RISK_LEVEL_ALIASES: Record<string, RiskLevel> = {
  safe: "Safe",
  benign: "Safe",
  legitimate: "Safe",
  low: "Low Risk",
  "low risk": "Low Risk",
  medium: "Medium Risk",
  "medium risk": "Medium Risk",
  inconclusive: "Medium Risk",
  elevated: "High Risk",
  high: "High Risk",
  "high risk": "High Risk",
  critical: "Critical",
  phishing: "High Risk",
};

const VALID_SCAN_TYPES: ScanType[] = ["url", "message", "qr", "screenshot"];

function toRiskLevel(raw: unknown): RiskLevel {
  if (typeof raw !== "string") return "Medium Risk";
  const trimmed = raw.trim().toLowerCase();
  const exact = VALID_RISK_LEVELS.find((l) => l.toLowerCase() === trimmed);
  if (exact) return exact;
  return RISK_LEVEL_ALIASES[trimmed] ?? "Medium Risk";
}

function toScanType(raw: unknown, fallback: ScanType = "url"): ScanType {
  if (typeof raw !== "string") return fallback;
  const found = VALID_SCAN_TYPES.find(
    (t) => t.toLowerCase() === raw.trim().toLowerCase(),
  );
  return found ?? fallback;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function normalizeEvidence(rawEvidence: unknown): string[] {
  if (!Array.isArray(rawEvidence)) return [];
  return rawEvidence
    .map((item) => {
      if (typeof item === "string") return item;
      if (isRecord(item)) {
        const title = typeof item.title === "string" ? item.title.trim() : "";
        const description =
          typeof item.description === "string" ? item.description.trim() : "";
        const severity =
          typeof item.severity === "string" ? item.severity.trim().toUpperCase() : "";
        const prefix = severity ? `[${severity}] ` : "";
        if (title && description) return `${prefix}${title}: ${description}`;
        if (description) return `${prefix}${description}`;
        if (title) return `${prefix}${title}`;
        if (typeof item.type === "string") return `${prefix}${item.type}`;
      }
      return String(item);
    })
    .filter((entry) => entry.length > 0);
}

function normalizeRecommendations(rawRecommendations: unknown): string[] {
  if (Array.isArray(rawRecommendations)) {
    return rawRecommendations
      .filter((r): r is string => typeof r === "string" && r.trim().length > 0);
  }
  if (typeof rawRecommendations === "string" && rawRecommendations.trim()) {
    return [rawRecommendations.trim()];
  }
  return [];
}

function normalizeLimitations(rawLimitations: unknown): string {
  if (typeof rawLimitations === "string" && rawLimitations.trim()) {
    return rawLimitations.trim();
  }
  if (Array.isArray(rawLimitations)) {
    const parts = rawLimitations.filter(
      (l): l is string => typeof l === "string" && l.trim().length > 0,
    );
    if (parts.length > 0) return parts.join(" ");
  }
  return "This analysis is based on static indicators returned by the backend. Results are probabilistic indicators and not a guarantee of safety or malicious intent.";
}

function normalizeStringArray(value: unknown): string[] {
  if (!Array.isArray(value)) return [];
  return value.filter((item): item is string => typeof item === "string");
}

function extractMessageDetails(
  raw: Record<string, unknown>,
): MessageAnalysisDetails | undefined {
  const modelPrediction =
    typeof raw.model_prediction === "string" ? raw.model_prediction : undefined;
  const modelConfidence =
    typeof raw.model_confidence === "number" ? raw.model_confidence : undefined;
  const modelVersion =
    typeof raw.model_version === "string" ? raw.model_version : undefined;

  let features: MessageExtractedFeatures | undefined;
  if (isRecord(raw.features)) {
    features = {
      urgency_detected:
        typeof raw.features.urgency_detected === "boolean"
          ? raw.features.urgency_detected
          : undefined,
      credential_request_detected:
        typeof raw.features.credential_request_detected === "boolean"
          ? raw.features.credential_request_detected
          : undefined,
      financial_request_detected:
        typeof raw.features.financial_request_detected === "boolean"
          ? raw.features.financial_request_detected
          : undefined,
      suspicious_phrases: Array.isArray(raw.features.suspicious_phrases)
        ? normalizeStringArray(raw.features.suspicious_phrases)
        : undefined,
      embedded_urls: Array.isArray(raw.features.embedded_urls)
        ? normalizeStringArray(raw.features.embedded_urls)
        : undefined,
    };
  }

  if (
    modelPrediction === undefined &&
    modelConfidence === undefined &&
    modelVersion === undefined &&
    features === undefined
  ) {
    return undefined;
  }

  return {
    modelPrediction,
    modelConfidence,
    modelVersion,
    features,
  };
}

export interface MapReportOptions {
  fallbackInput?: string;
  fallbackScanType?: ScanType;
}

/**
 * Map a single raw FastAPI response into the unified `ScanReport`
 * consumed by all UI components.
 */
export function mapRawToScanReport(
  raw: RawScanResponse | Record<string, unknown>,
  options?: MapReportOptions,
): ScanReport {
  const record = raw as Record<string, unknown>;

  const rawRiskScore = record.risk_score;
  const numericScore =
    typeof rawRiskScore === "number" && Number.isFinite(rawRiskScore)
      ? Math.max(0, Math.min(100, Math.round(rawRiskScore)))
      : null;

  const rawRiskLevel =
    typeof record.risk_level === "string" ? record.risk_level : undefined;
  const isInconclusive =
    numericScore === null ||
    (rawRiskLevel !== undefined &&
      rawRiskLevel.trim().toLowerCase() === "inconclusive");

  const scannedInput =
    (typeof record.scanned_input === "string" && record.scanned_input) ||
    (typeof record.message === "string" && record.message) ||
    (typeof record.text === "string" && record.text) ||
    (typeof record.normalized_url === "string" && record.normalized_url) ||
    options?.fallbackInput ||
    "";

  const classification =
    typeof record.classification === "string" && record.classification.trim()
      ? record.classification
      : "Unclassified";

  const attackStrategy =
    typeof record.attack_strategy === "string" && record.attack_strategy.trim()
      ? record.attack_strategy
      : "No attack-strategy inference was provided for this scan.";

  const scanId = typeof record.scan_id === "string" ? record.scan_id : undefined;
  const messageDetails = extractMessageDetails(record);

  return {
    scanType: toScanType(record.scan_type, options?.fallbackScanType ?? "url"),
    scannedInput,
    riskScore: numericScore ?? 0,
    riskLevel: toRiskLevel(rawRiskLevel),
    classification,
    evidence: normalizeEvidence(record.evidence),
    attackStrategy,
    recommendations: normalizeRecommendations(record.recommendations),
    limitations: normalizeLimitations(record.limitations),
    ...(scanId ? { scanId } : {}),
    ...(rawRiskLevel ? { rawRiskLevel } : {}),
    ...(isInconclusive ? { isInconclusive: true } : {}),
    ...(messageDetails ? { messageDetails } : {}),
  };
}
