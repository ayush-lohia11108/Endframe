/**
 * Mock Message-scanner fixtures.
 *
 * Every fixture is a complete `ScanReport` (scanType: "message") using
 * controlled synthetic examples so mock mode renders identically to live
 * backend JSON responses.
 */

import type { ScanReport } from "@/types/scan";

export const MESSAGE_MOCK_SAFE: ScanReport = {
  scanType: "message",
  scannedInput:
    "Hi team, the project review is scheduled for 2:00 PM tomorrow in the main meeting room. Please bring the latest status update.",
  riskScore: 8,
  riskLevel: "Safe",
  classification: "Legitimate Pattern",
  evidence: [
    "No urgency or threat-based coercion phrases detected",
    "No requests for passwords, OTPs, PINs, or payment details",
    "No embedded URLs or suspicious redirect links present",
  ],
  attackStrategy:
    "No attack strategy detected. The message reflects routine workplace scheduling communication without social-engineering indicators.",
  recommendations: [
    "No immediate phishing indicators were detected in this message.",
    "Continue to verify unexpected requests involving sensitive data through a known channel.",
  ],
  limitations:
    "This analysis is based on static text patterns and local classification indicators. It cannot verify sender identity or mail-server authentication headers.",
  messageDetails: {
    modelPrediction: "legitimate",
    modelConfidence: 0.94,
    modelVersion: "tfidf-logreg-v1",
    features: {
      urgency_detected: false,
      credential_request_detected: false,
      financial_request_detected: false,
      suspicious_phrases: [],
      embedded_urls: [],
    },
  },
};

export const MESSAGE_MOCK_SUSPICIOUS: ScanReport = {
  scanType: "message",
  scannedInput:
    "We detected unusual activity on your bank profile. Reply with your one-time password (OTP) so our security team can stop the transfer.",
  riskScore: 78,
  riskLevel: "High Risk",
  classification: "Credential Harvesting — OTP / Account Pretext",
  evidence: [
    "Credential request indicator: asks the recipient to reply with a one-time password (OTP)",
    "Suspicious phrase indicator: references 'unusual activity' on a bank profile",
    "Legitimate banks and security teams do not ask users to share OTP codes",
  ],
  attackStrategy:
    "The sender uses fear of an unauthorized bank transfer to create urgency and persuade the target to hand over a one-time password, enabling account takeover.",
  recommendations: [
    "Do not reply to this message or share your OTP, PIN, or password.",
    "Contact your bank directly using the official phone number on the back of your card or official app.",
    "Report and block the sender.",
  ],
  limitations:
    "Analysis relies on static linguistic and rule-based indicators. Results are probabilistic indicators and not definitive proof of intent.",
  messageDetails: {
    modelPrediction: "phishing",
    modelConfidence: 0.89,
    modelVersion: "tfidf-logreg-v1",
    features: {
      urgency_detected: false,
      credential_request_detected: true,
      financial_request_detected: false,
      suspicious_phrases: ["unusual activity"],
      embedded_urls: [],
    },
  },
};

export const MESSAGE_MOCK_CRITICAL: ScanReport = {
  scanType: "message",
  scannedInput:
    "URGENT: Your mailbox will be disabled today. Confirm your password immediately at https://mailbox-security-check.example/restore to avoid losing access.",
  riskScore: 93,
  riskLevel: "Critical",
  classification: "Credential Harvesting — Urgent Account Threat",
  evidence: [
    "Urgency indicator: demands immediate action ('immediately', 'today') under threat of mailbox disabling",
    "Credential request indicator: explicitly asks to confirm password",
    "Embedded URL indicator: directs target to external domain 'mailbox-security-check.example'",
  ],
  attackStrategy:
    "The attacker combines time pressure and fear of losing mailbox access to push the recipient into clicking the embedded link and submitting their login credentials on a lookalike form.",
  recommendations: [
    "Do not open the embedded link or enter your password.",
    "Check your account status directly by navigating to your official email provider.",
    "If you already submitted credentials, change your password immediately and enable MFA.",
    "Report the message to your IT or security team.",
  ],
  limitations:
    "This analysis inspects the message text and extracted URL strings statically without visiting or crawling the embedded link.",
  messageDetails: {
    modelPrediction: "phishing",
    modelConfidence: 0.96,
    modelVersion: "tfidf-logreg-v1",
    features: {
      urgency_detected: true,
      credential_request_detected: true,
      financial_request_detected: false,
      suspicious_phrases: ["confirm your password"],
      embedded_urls: ["https://mailbox-security-check.example/restore"],
    },
  },
};

/** Keyed lookup for mock mode — maps normalised trimmed text → fixture. */
export const MESSAGE_MOCK_RESULTS: Record<string, ScanReport> = {
  [MESSAGE_MOCK_SAFE.scannedInput.toLowerCase()]: MESSAGE_MOCK_SAFE,
  [MESSAGE_MOCK_SUSPICIOUS.scannedInput.toLowerCase()]: MESSAGE_MOCK_SUSPICIOUS,
  [MESSAGE_MOCK_CRITICAL.scannedInput.toLowerCase()]: MESSAGE_MOCK_CRITICAL,
};
