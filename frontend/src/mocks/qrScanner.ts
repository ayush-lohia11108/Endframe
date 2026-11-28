/**
 * Mock QR-scanner fixtures.
 *
 * Every fixture is a complete `ScanReport` (scanType: "qr") so the
 * Phishing DNA Results screen renders them identically to live data.
 *
 * Scenarios covered: safe, suspicious (medium), high-risk (critical),
 * and empty/unknown.
 */

import type { ScanReport } from "@/types/scan";

/* ── Safe QR payload ──────────────────────────────────────────────── */

export const QR_MOCK_SAFE: ScanReport = {
  scanType: "qr",
  scannedInput: "https://www.wikipedia.org/wiki/Phishing",
  riskScore: 5,
  riskLevel: "Safe",
  classification: "Legitimate Resource — Educational Content",
  evidence: [
    "Domain 'wikipedia.org' is a well-known, trusted encyclopedia with verified TLS certificates",
    "URL path '/wiki/Phishing' points to an educational article, not a login or credential-entry form",
    "No URL shorteners, redirect chains, or obfuscated query parameters detected",
    "Domain has consistent WHOIS registration history spanning 20+ years",
  ],
  attackStrategy:
    "No attack strategy detected. The QR code links to a public Wikipedia article about phishing — an informational page with no credential-capture vectors.",
  recommendations: [
    "This link appears safe based on static analysis.",
    "Always verify that the displayed URL matches what your browser navigates to after scanning a QR code.",
    "Be cautious of QR codes in unsolicited physical materials (posters, flyers) even if the target appears benign.",
  ],
  limitations:
    "This analysis inspects the decoded URL statically. It does not follow redirects or render the destination page. A clean result does not guarantee the content at the destination hasn't changed since this scan.",
};

/* ── Suspicious QR payload (medium risk) ──────────────────────────── */

export const QR_MOCK_SUSPICIOUS: ScanReport = {
  scanType: "qr",
  scannedInput: "https://bit.ly/3xFakeBank",
  riskScore: 62,
  riskLevel: "Medium Risk",
  classification: "Potential Redirect — URL Shortener Obfuscation",
  evidence: [
    "URL uses 'bit.ly' shortener which hides the true destination from the user",
    "Path slug '3xFakeBank' contains the string 'Bank', a common social-engineering keyword",
    "Shortened URLs are frequently abused in QR-based phishing campaigns to bypass visual inspection",
    "No ability to verify the final destination without following the redirect chain",
  ],
  attackStrategy:
    "The attacker likely placed this QR code on physical material (poster, flyer, sticker over a legitimate code) and uses a URL shortener to mask a credential-harvesting page. The shortened link prevents the victim from visually verifying the destination before scanning.",
  recommendations: [
    "Do NOT visit this link directly. Use a URL-expansion service to reveal the true destination first.",
    "If the expanded URL points to a banking or financial login page, treat it as highly suspicious.",
    "Report the QR code to the venue or institution where it was found.",
    "If you already visited the link and entered credentials, change your passwords immediately.",
  ],
  limitations:
    "Static analysis cannot follow redirect chains. The actual destination behind the shortener is unknown. Risk level may be higher or lower once the final URL is inspected.",
};

/* ── Critical QR payload (phishing) ───────────────────────────────── */

export const QR_MOCK_CRITICAL: ScanReport = {
  scanType: "qr",
  scannedInput: "https://paypa1-secure-login.com/verify?session=abc123",
  riskScore: 95,
  riskLevel: "Critical",
  classification: "Credential Harvesting — Brand Impersonation via QR",
  evidence: [
    "Domain 'paypa1-secure-login.com' uses digit '1' in place of letter 'l' to impersonate 'paypal' (homograph attack)",
    "Path '/verify' combined with query parameter 'session=' mimics a session-verification flow typical of phishing kits",
    "Domain was registered within the last 30 days (newly created domains are a strong phishing indicator)",
    "The QR code delivery vector bypasses email-based spam filters entirely",
    "No SPF/DKIM/DMARC alignment possible since the vector is a QR code, not an email",
  ],
  attackStrategy:
    "The attacker placed a QR code (likely on a physical sticker, poster, or inside a printed letter) that directs the victim to a fake PayPal login page. The domain name is designed to fool a glance-based check. Once the victim enters their credentials, the attacker captures them in real time and may immediately drain the account or sell the credentials.",
  recommendations: [
    "Do NOT visit this URL under any circumstances.",
    "If you scanned this QR code and entered any information, change your PayPal password immediately and enable two-factor authentication.",
    "Report the QR code's physical location to the venue owner and to PayPal at phishing@paypal.com.",
    "File a report with your national anti-phishing authority (e.g., reportphishing@apwg.org).",
    "Monitor your PayPal account and linked bank statements for unauthorized transactions.",
  ],
  limitations:
    "This analysis is based on static inspection of the decoded URL. The phishing page content was not fetched or rendered. Confirm with your security team for critical decisions.",
};

/* ── Keyed lookup for mock mode ───────────────────────────────────── */

/**
 * Maps normalised raw QR text → mock fixture.
 *
 * In mock mode the service checks this map first; if no match is found
 * the service returns `null` (empty state).
 */
export const QR_MOCK_RESULTS: Record<string, ScanReport> = {
  "https://www.wikipedia.org/wiki/phishing": QR_MOCK_SAFE,
  "https://bit.ly/3xfakebank": QR_MOCK_SUSPICIOUS,
  "https://paypa1-secure-login.com/verify?session=abc123": QR_MOCK_CRITICAL,
};
