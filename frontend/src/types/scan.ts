/**
 * Shared TypeScript interfaces for scan results.
 *
 * These types mirror the FastAPI response contract so the frontend and
 * backend stay in sync. When the backend schema changes, update ONLY
 * `src/services/mappers.ts` to adapt — components consume these types
 * unchanged.
 */

import type { MessageAnalysisDetails } from "./messageScanner";

/* ── Risk levels ───────────────────────────────────────────────────── */

export type RiskLevel =
  | "Safe"
  | "Low Risk"
  | "Medium Risk"
  | "High Risk"
  | "Critical";

/* ── Scan input types ──────────────────────────────────────────────── */

export type ScanType = "url" | "message" | "qr" | "screenshot";

/* ── Unified Phishing DNA report ───────────────────────────────────── */

/**
 * Unified scan report returned by every scanner module.
 * The Phishing DNA Results screen renders this interface identically
 * regardless of whether the input was a URL, message, QR code, or
 * screenshot.
 */
export interface ScanReport {
  /** The type of scanner that produced this report. */
  scanType: ScanType;
  /** The raw input that was scanned (URL, email, message text, etc.). */
  scannedInput: string;
  /** Overall risk score from 0 (safe) to 100 (critical). */
  riskScore: number;
  /** Human-readable risk severity label. */
  riskLevel: RiskLevel;
  /** Threat classification when supported by evidence. */
  classification: string;
  /** Concrete red flags / indicators detected. */
  evidence: string[];
  /** How the attacker is attempting to manipulate the target (inference). */
  attackStrategy: string;
  /** Clear next-step recommendations. */
  recommendations: string[];
  /** Explicit note on what the analysis cannot guarantee. */
  limitations: string;
  /** Optional backend scan identifier when provided. */
  scanId?: string;
  /** Original risk_level string returned by backend JSON (e.g. "inconclusive"). */
  rawRiskLevel?: string;
  /** True when backend returned null risk_score or inconclusive risk_level. */
  isInconclusive?: boolean;
  /** Optional structured message analysis fields returned by backend JSON. */
  messageDetails?: MessageAnalysisDetails;
}

/* ── Raw backend response (snake_case from FastAPI) ────────────────── */

/**
 * Shape of the JSON the FastAPI backend returns.
 * Only `src/services/mappers.ts` should import this — components never
 * touch raw API shapes directly.
 */
export interface RawScanResponse {
  scan_type: string;
  scanned_input: string;
  risk_score: number;
  risk_level: string;
  classification: string;
  evidence: string[];
  attack_strategy: string;
  recommendations: string[];
  limitations: string;
}

/* ── Service-layer error ───────────────────────────────────────────── */

export interface ScanError {
  message: string;
  code?: string;
}
