/**
 * QR Scanner types — state machine, request payload, and scanner-specific
 * error codes.
 *
 * The scan *result* uses the shared `ScanReport` interface so the Phishing
 * DNA Results screen works identically regardless of input type.
 */

import type { ScanReport } from "./scan";

/* ── QR-specific error codes ──────────────────────────────────────── */

export type QrErrorCode =
  | "PERMISSION_DENIED"
  | "NO_CAMERA"
  | "CAMERA_IN_USE"
  | "INSECURE_CONTEXT"
  | "UNREADABLE_QR"
  | "EMPTY_PAYLOAD"
  | "API_ERROR"
  | "UNKNOWN";

export interface QrScanError {
  code: QrErrorCode;
  message: string;
}

/* ── Scanner UI state machine ─────────────────────────────────────── */

export type QrScannerState =
  | { status: "idle" }
  | { status: "requesting_permission" }
  | { status: "scanning" }
  | { status: "analyzing"; rawText: string }
  | { status: "success"; rawText: string; report: ScanReport }
  | { status: "empty"; rawText: string }
  | { status: "error"; error: QrScanError; rawText?: string };

/* ── Service request payload (sent to backend) ────────────────────── */

export interface QrScanRequest {
  raw_text: string;
}
