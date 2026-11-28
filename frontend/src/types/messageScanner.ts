/**
 * Message Scanner types — state machine, request payload, and optional
 * structured backend metadata.
 *
 * The scan *result* uses the shared `ScanReport` interface so the Phishing
 * DNA Results screen works identically regardless of input type.
 */

import type { ScanReport } from "./scan";

/* ── Optional structured details returned by backend JSON ─────────── */

export interface MessageExtractedFeatures {
  urgency_detected?: boolean;
  credential_request_detected?: boolean;
  financial_request_detected?: boolean;
  suspicious_phrases?: string[];
  embedded_urls?: string[];
}

export interface MessageAnalysisDetails {
  modelPrediction?: string;
  modelConfidence?: number;
  modelVersion?: string;
  features?: MessageExtractedFeatures;
}

/* ── Scanner UI state machine ─────────────────────────────────────── */

export type MessageScannerState =
  | { status: "idle" }
  | { status: "loading"; input: string; fileName?: string }
  | { status: "success"; input: string; fileName?: string; report: ScanReport }
  | { status: "empty"; input: string; fileName?: string }
  | { status: "error"; input: string; fileName?: string; message: string };

/* ── Service request payload (sent to backend JSON endpoint) ──────── */

export interface MessageScanRequest {
  message: string;
}
