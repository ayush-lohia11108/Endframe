/**
 * URL Scanner service.
 *
 * Components call `scanUrl()` — they never know whether the response
 * came from a mock fixture or the live FastAPI backend.
 */

import type { ScanReport, RawScanResponse } from "@/types/scan";
import { USE_MOCK_API, API_BASE_URL, mockDelay } from "./config";
import { mapRawToScanReport } from "./mappers";
import { URL_MOCK_RESULTS } from "@/mocks/urlScanner";

/**
 * Analyse a URL or email address.
 *
 * @returns `ScanReport` on success, or `null` when mock mode has no
 *          fixture for the given input (simulates an empty/unknown result).
 * @throws  An `Error` on network failure or backend error.
 */
export async function scanUrl(input: string): Promise<ScanReport | null> {
  const normalised = input.trim().toLowerCase();

  if (USE_MOCK_API) {
    await mockDelay();

    // Simulate an error state when the user types "error" (for testing).
    if (normalised === "error") {
      throw new Error("Simulated network error — the backend is unreachable.");
    }

    const fixture = URL_MOCK_RESULTS[normalised];
    return fixture ?? null;
  }

  // ── Live backend path (activated when VITE_USE_MOCK_API=false) ──
  const response = await fetch(`${API_BASE_URL}/api/analyze/url`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ url: normalised }),
  });

  if (!response.ok) {
    const text = await response.text().catch(() => "Unknown error");
    throw new Error(`Backend error ${response.status}: ${text}`);
  }

  const raw: RawScanResponse = await response.json();
  return mapRawToScanReport(raw);
}
