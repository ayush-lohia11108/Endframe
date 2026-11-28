/**
 * Message Scanner service.
 *
 * Components call `scanMessage()` — they never know whether the response
 * came from a mock fixture or the live FastAPI backend.
 */

import type { RawScanResponse, ScanReport } from "@/types/scan";
import { USE_MOCK_API, API_BASE_URL, mockDelay } from "./config";
import { mapRawToScanReport } from "./mappers";
import { MESSAGE_MOCK_RESULTS } from "@/mocks/messageScanner";

const MESSAGE_ANALYZE_ENDPOINT = `${API_BASE_URL}/api/analyze/message`;

async function postMessagePayload(
  payload: Record<string, string>,
): Promise<Response> {
  return fetch(MESSAGE_ANALYZE_ENDPOINT, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
}

function detectMissingBodyField(errorText: string): string | null {
  try {
    const parsed = JSON.parse(errorText) as {
      detail?: Array<{ loc?: unknown[]; type?: string }>;
    };
    if (!Array.isArray(parsed.detail)) return null;
    for (const item of parsed.detail) {
      if (
        Array.isArray(item.loc) &&
        item.loc[0] === "body" &&
        typeof item.loc[1] === "string" &&
        (item.loc[1] === "text" ||
          item.loc[1] === "content" ||
          item.loc[1] === "message")
      ) {
        return item.loc[1];
      }
    }
  } catch {
    return null;
  }
  return null;
}

function formatBackendError(status: number, rawText: string): string {
  try {
    const parsed = JSON.parse(rawText) as {
      detail?: string | Array<{ msg?: string }>;
    };
    if (typeof parsed.detail === "string") {
      return `Backend error ${status}: ${parsed.detail}`;
    }
    if (Array.isArray(parsed.detail) && parsed.detail[0]?.msg) {
      return `Backend error ${status}: ${parsed.detail[0].msg}`;
    }
  } catch {
    // Fall back to raw text below.
  }
  return `Backend error ${status}: ${rawText || "Unknown error"}`;
}

/**
 * Analyse a suspicious email, SMS, or chat message via the deployed backend
 * (or mock fixtures when `VITE_USE_MOCK_API` is enabled).
 *
 * @returns `ScanReport` mapped from backend JSON, or `null` when mock mode has
 *          no fixture for the given input.
 * @throws  An `Error` on empty input, network failure, or backend error.
 */
export async function scanMessage(input: string): Promise<ScanReport | null> {
  const trimmed = input.trim();
  if (!trimmed) {
    throw new Error("Message text must not be empty.");
  }

  const normalised = trimmed.toLowerCase();

  if (USE_MOCK_API) {
    await mockDelay();

    // Simulate an error state when the user types "error" (for testing).
    if (normalised === "error") {
      throw new Error("Simulated network error — the backend is unreachable.");
    }

    const fixture = MESSAGE_MOCK_RESULTS[normalised];
    return fixture ?? null;
  }

  // ── Live backend path (activated when VITE_USE_MOCK_API=false) ──
  let response = await postMessagePayload({ message: trimmed });

  // If the deployed FastAPI schema expects `{ text: ... }` or `{ content: ... }`,
  // retry once using the field name reported in the 422 validation payload.
  if (response.status === 422) {
    const errorText = await response.text().catch(() => "");
    const expectedField = detectMissingBodyField(errorText);
    if (expectedField && expectedField !== "message") {
      response = await postMessagePayload({ [expectedField]: trimmed });
    } else {
      throw new Error(formatBackendError(response.status, errorText));
    }
  }

  if (!response.ok) {
    const text = await response.text().catch(() => "Unknown error");
    throw new Error(formatBackendError(response.status, text));
  }

  const raw = (await response.json()) as RawScanResponse | Record<string, unknown>;
  return mapRawToScanReport(raw, {
    fallbackInput: trimmed,
    fallbackScanType: "message",
  });
}
