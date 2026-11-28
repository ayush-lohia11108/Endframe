/**
 * Service-layer configuration driven by Vite environment variables.
 *
 * Toggle `VITE_USE_MOCK_API` in `.env` to switch between mock fixtures
 * and the live FastAPI backend without changing any component code.
 */

/** When `true`, service functions return mock data instead of calling the backend. */
export const USE_MOCK_API: boolean =
  import.meta.env.VITE_USE_MOCK_API !== "false";

/** Base URL for the FastAPI backend (unused while mock mode is on). */
export const API_BASE_URL: string =
  (import.meta.env.VITE_API_BASE_URL as string) || "http://localhost:8000";

/**
 * Simulate realistic network latency in mock mode.
 * Returns a random delay between `min` and `max` milliseconds.
 */
export function mockDelay(min = 500, max = 900): Promise<void> {
  const ms = Math.floor(Math.random() * (max - min + 1)) + min;
  return new Promise((resolve) => setTimeout(resolve, ms));
}
