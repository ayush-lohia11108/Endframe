/**
 * QR Scanner service.
 *
 * Components call `scanQrPayload()` — they never know whether the
 * response came from a mock fixture or the live FastAPI backend.
 */

import type { ScanReport, RawScanResponse } from "@/types/scan";
import type { QrScanRequest } from "@/types/qrScanner";
import { USE_MOCK_API, API_BASE_URL, mockDelay } from "./config";
import { mapRawToScanReport } from "./mappers";
import { QR_MOCK_RESULTS } from "@/mocks/qrScanner";

/**
 * Analyse a raw QR-code payload for phishing indicators.
 *
 * @param payload  The request with the decoded raw text.
 * @returns `ScanReport` on success, or `null` when mock mode has no
 *          fixture for the given input (simulates an empty/unknown result).
 * @throws  An `Error` on network failure or backend error.
 */
export async function scanQrPayload(
  payload: QrScanRequest,
): Promise<ScanReport | null> {
  const normalised = payload.raw_text.trim().toLowerCase();

  if (USE_MOCK_API) {
    await mockDelay();

    // Simulate an error state when the user types / scans "error".
    if (normalised === "error") {
      throw new Error("Simulated network error — the backend is unreachable.");
    }

    const fixture = QR_MOCK_RESULTS[normalised];
    return fixture ?? null;
  }

  // ── Live backend path (activated when VITE_USE_MOCK_API=false) ──
  const response = await fetch(`${API_BASE_URL}/api/analyze/qr`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });

  if (!response.ok) {
    const text = await response.text().catch(() => "Unknown error");
    throw new Error(`Backend error ${response.status}: ${text}`);
  }

  const raw: RawScanResponse = await response.json();
  return mapRawToScanReport(raw);
}
