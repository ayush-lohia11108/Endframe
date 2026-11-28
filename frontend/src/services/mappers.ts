/**
 * Adapter layer: raw FastAPI response → frontend `ScanReport`.
 *
 * When backend field names, casing, or structure change, ONLY this
 * file needs updating — every component consumes the mapped type.
 */

import type { RawScanResponse, ScanReport, RiskLevel, ScanType } from "@/types/scan";

const VALID_RISK_LEVELS: RiskLevel[] = [
  "Safe",
  "Low Risk",
  "Medium Risk",
  "High Risk",
  "Critical",
];

const VALID_SCAN_TYPES: ScanType[] = ["url", "message", "qr", "screenshot"];

function toRiskLevel(raw: string): RiskLevel {
  const found = VALID_RISK_LEVELS.find(
    (l) => l.toLowerCase() === raw.toLowerCase(),
  );
  return found ?? "Medium Risk";
}

function toScanType(raw: string): ScanType {
  const found = VALID_SCAN_TYPES.find(
    (t) => t.toLowerCase() === raw.toLowerCase(),
  );
  return found ?? "url";
}

/**
 * Map a single raw FastAPI response into the unified `ScanReport`
 * consumed by all UI components.
 */
export function mapRawToScanReport(raw: RawScanResponse): ScanReport {
  return {
    scanType: toScanType(raw.scan_type),
    scannedInput: raw.scanned_input,
    riskScore: raw.risk_score,
    riskLevel: toRiskLevel(raw.risk_level),
    classification: raw.classification,
    evidence: raw.evidence,
    attackStrategy: raw.attack_strategy,
    recommendations: raw.recommendations,
    limitations: raw.limitations,
  };
}
