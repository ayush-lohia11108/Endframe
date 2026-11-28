"""Offline message feature extraction and TF-IDF + LogisticRegression inference.

This module performs purely local rule/regex feature extraction and scikit-learn
pipeline inference. It never resolves DNS, opens sockets, fetches URLs, or
computes risk scores or final phishing verdicts.
"""

from __future__ import annotations

import os
import re
import threading
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

import joblib

ANALYZER_SOURCE = "message_static_analyzer"
MODEL_VERSION = "tfidf-logreg-v1"
DEFAULT_MODEL_ARTIFACT_PATH = Path("models/artifacts/tfidf_logreg_v1.joblib")
DEFAULT_EVAL_ARTIFACT_PATH = Path("models/artifacts/tfidf_logreg_v1_eval_split.joblib")

SeverityLevel = Literal["low", "medium", "high", "critical"]
ModelLabel = Literal["phishing", "legitimate"]

# Matches explicit http(s):// URLs or www. hosts while stopping before whitespace/delimiters.
_URL_CANDIDATE_RE = re.compile(
    r"(?i)\b(?:https?://|www\.)[^\s<>\"'`\)\]\}]+"
)

# Trailing punctuation often attached to URLs in prose or SMS/email bodies.
_TRAILING_PUNCTUATION_RE = re.compile(r"[.,;:!?\"'\]\)\}>]+$")

# Urgency indicators: time pressure or immediate action demands.
URGENCY_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\b(?:act|respond|reply|confirm|verify|update|pay|click)\s+now\b", re.IGNORECASE),
    re.compile(r"\bwithin\s+\d+\s+(?:hours?|hrs?|minutes?|mins?|days?)\b", re.IGNORECASE),
    re.compile(r"\b(?:final\s+notice|last\s+warning|final\s+warning|urgent\s+action)\b", re.IGNORECASE),
    re.compile(r"\b(?:expires?|expiring)\s+(?:today|tonight|soon|shortly)\b", re.IGNORECASE),
    re.compile(r"\bimmediately\b", re.IGNORECASE),
)

# Credential request indicators: explicit requests for secrets, codes, or login verification.
CREDENTIAL_REQUEST_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\b(?:enter|provide|confirm|reset|verify)\s+(?:your\s+)?(?:password|passcode|pin|otp)\b", re.IGNORECASE),
    re.compile(r"\b(?:one-time\s+password|verification\s+code|security\s+code|2fa\s+code|mfa\s+code)\b", re.IGNORECASE),
    re.compile(r"\b(?:login\s+credentials?|account\s+password|social\s+security\s+number|\bssn\b)\b", re.IGNORECASE),
)

# Financial request indicators: transfers, gift cards, invoices, or payment demands.
FINANCIAL_REQUEST_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\b(?:wire\s+transfer|bank\s+transfer|ach\s+transfer)\b", re.IGNORECASE),
    re.compile(r"\b(?:gift\s+cards?|itunes\s+card|google\s+play\s+card|steam\s+card)\b", re.IGNORECASE),
    re.compile(r"\b(?:overdue\s+(?:invoice|payment|balance)|past\s+due\s+(?:invoice|payment|balance))\b", re.IGNORECASE),
    re.compile(r"\b(?:send\s+(?:money|funds|payment)|payment\s+required|settle\s+your\s+balance)\b", re.IGNORECASE),
)

# High-signal suspicious phrases commonly seen in social-engineering lures.
SUSPICIOUS_PHRASE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\baccount\s+(?:suspended|locked|disabled|restricted|terminated)\b", re.IGNORECASE),
    re.compile(r"\bunusual\s+(?:sign-?in|login|activity)\b", re.IGNORECASE),
    re.compile(r"\bverify\s+(?:your\s+)?(?:identity|account)\b", re.IGNORECASE),
    re.compile(r"\bconfirm\s+(?:your\s+)?(?:identity|account\s+details?)\b", re.IGNORECASE),
    re.compile(r"\bsecurity\s+alert\b", re.IGNORECASE),
    re.compile(r"\b(?:claim\s+your\s+(?:reward|prize|refund)|you\s+have\s+won)\b", re.IGNORECASE),
)


@dataclass(frozen=True)
class MessageFeatures:
    """Rule-extracted structural and linguistic features from a message."""

    urgency_detected: bool
    credential_request_detected: bool
    financial_request_detected: bool
    suspicious_phrases: list[str]
    embedded_urls: list[str]

    def to_dict(self) -> dict[str, Any]:
        return {
            "urgency_detected": self.urgency_detected,
            "credential_request_detected": self.credential_request_detected,
            "financial_request_detected": self.financial_request_detected,
            "suspicious_phrases": list(self.suspicious_phrases),
            "embedded_urls": list(self.embedded_urls),
        }


def _safe_text(text: Any) -> str:
    """Return a string for safe offline processing; non-strings/None become ''."""
    if not isinstance(text, str):
        return ""
    return text


def extract_urls(text: str) -> list[str]:
    """Extract URL candidates from text as strings without any network activity."""
    if not text:
        return []

    seen: set[str] = set()
    urls: list[str] = []

    for match in _URL_CANDIDATE_RE.finditer(text):
        candidate = _TRAILING_PUNCTUATION_RE.sub("", match.group(0))
        # Strip unmatched closing parens/brackets if internal parens were balanced.
        while candidate.endswith(")") and candidate.count(")") > candidate.count("("):
            candidate = candidate[:-1]
        while candidate.endswith("]") and candidate.count("]") > candidate.count("["):
            candidate = candidate[:-1]

        # Basic sanity check: must have a host portion after '://' or 'www.'.
        if candidate.lower().startswith(("http://", "https://")):
            after_scheme = candidate.split("://", 1)[1]
            host_part = after_scheme.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
            if not host_part or host_part.startswith((".", ":")):
                continue
        elif candidate.lower().startswith("www."):
            host_part = candidate.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
            if len(host_part) <= 4 or "." not in host_part[4:]:
                continue

        if candidate and candidate not in seen:
            seen.add(candidate)
            urls.append(candidate)

    return urls


def _collect_matches(patterns: tuple[re.Pattern[str], ...], text: str) -> list[str]:
    """Return deduplicated matched substrings preserving order of appearance."""
    matches: list[tuple[int, str]] = []
    seen_lower: set[str] = set()
    for pattern in patterns:
        for m in pattern.finditer(text):
            matched_str = m.group(0).strip()
            key = matched_str.lower()
            if matched_str and key not in seen_lower:
                seen_lower.add(key)
                matches.append((m.start(), matched_str))
    matches.sort(key=lambda item: item[0])
    return [value for _, value in matches]


def extract_message_features(text: Any) -> MessageFeatures:
    """Extract rule-based features from raw input safely without network I/O."""
    clean_text = _safe_text(text)
    if not clean_text.strip():
        return MessageFeatures(
            urgency_detected=False,
            credential_request_detected=False,
            financial_request_detected=False,
            suspicious_phrases=[],
            embedded_urls=[],
        )

    urgency_matches = _collect_matches(URGENCY_PATTERNS, clean_text)
    credential_matches = _collect_matches(CREDENTIAL_REQUEST_PATTERNS, clean_text)
    financial_matches = _collect_matches(FINANCIAL_REQUEST_PATTERNS, clean_text)
    suspicious_phrases = _collect_matches(SUSPICIOUS_PHRASE_PATTERNS, clean_text)
    embedded_urls = extract_urls(clean_text)

    return MessageFeatures(
        urgency_detected=bool(urgency_matches),
        credential_request_detected=bool(credential_matches),
        financial_request_detected=bool(financial_matches),
        suspicious_phrases=suspicious_phrases,
        embedded_urls=embedded_urls,
    )