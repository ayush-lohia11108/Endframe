/**
 * Mock URL-scanner fixtures.
 *
 * Every fixture is a complete `ScanReport` so components can render
 * them identically to live data. Add new scenarios (medium-risk,
 * low-risk, edge cases) here without touching any UI code.
 */

import type { ScanReport } from "@/types/scan";

export const URL_MOCK_SAFE: ScanReport = {
  scanType: "url",
  scannedInput: "paypal@support-helpdesk.com",
  riskScore: 12,
  riskLevel: "Safe",
  classification: "Legitimate Pattern",
  evidence: [
    "Domain 'support-helpdesk.com' does not mimic any known brand via homograph or typosquatting",
    "No suspicious path parameters or credential-capture indicators detected",
    "Sender address format follows standard corporate conventions",
    "No URL shorteners or redirect chains present",
  ],
  attackStrategy:
    "No attack strategy detected. The address follows a conventional support-email pattern and does not exhibit indicators associated with phishing campaigns.",
  recommendations: [
    "This address does not raise any immediate red flags based on static analysis.",
    "As always, verify the sender independently if the message requests sensitive information.",
    "Check the full email headers if you want additional confirmation of origin.",
  ],
  limitations:
    "This analysis is based on static pattern matching and domain inspection only. The address was not verified against a live mail server. A clean result does not guarantee the sender is trustworthy — always apply caution with unexpected requests.",
};

export const URL_MOCK_CRITICAL: ScanReport = {
  scanType: "url",
  scannedInput: "paypa1@support-helpdesk.com",
  riskScore: 91,
  riskLevel: "Critical",
  classification: "Credential Harvesting — Brand Impersonation",
  evidence: [
    "Sender uses 'paypa1' — the letter 'l' replaced with digit '1' to mimic 'paypal' (homograph substitution)",
    "Domain 'support-helpdesk.com' is not an official PayPal domain (paypal.com)",
    "Pattern matches known PayPal phishing campaigns using lookalike sender addresses",
    "The combination of brand impersonation + generic support domain is a high-confidence phishing indicator",
    "No SPF/DKIM alignment expected for this non-PayPal domain",
  ],
  attackStrategy:
    "The attacker is impersonating PayPal by substituting the letter 'l' with the digit '1' in the sender name, hoping recipients will not notice the difference at a glance. Messages from this address likely contain urgent language prompting the target to click a link and enter their PayPal credentials on a fake login page controlled by the attacker.",
  recommendations: [
    "Do not click any links or download attachments from this sender.",
    "Do not reply or provide any personal or financial information.",
    "If you've already interacted with a message from this address, change your PayPal password immediately and enable two-factor authentication.",
    "Report this address to PayPal at phishing@paypal.com and mark it as phishing in your email client.",
    "Warn others in your organization who may have received the same message.",
  ],
  limitations:
    "This analysis is based on static sender-address inspection and pattern matching. The actual email content was not analysed. Results are strong indicators but not definitive proof of malicious intent. Consult your security team for critical decisions.",
};

/** Keyed lookup for mock mode — maps normalised input → fixture. */
export const URL_MOCK_RESULTS: Record<string, ScanReport> = {
  "paypal@support-helpdesk.com": URL_MOCK_SAFE,
  "paypa1@support-helpdesk.com": URL_MOCK_CRITICAL,
};
