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
    re.compile(r"\b(?:act|respond|reply|confirm|verify|update|pay|click)(?:\s+\w+){0,3}\s+now\b", re.IGNORECASE),
    re.compile(r"\bwithin\s+\d+\s+(?:hours?|hrs?|minutes?|mins?|days?)\b", re.IGNORECASE),
    re.compile(r"\b(?:final\s+notice|last\s+warning|final\s+warning|urgent\s+action)\b", re.IGNORECASE),
    re.compile(r"\b(?:expires?|expiring)\s+(?:today|tonight|soon|shortly)\b", re.IGNORECASE),
    re.compile(r"\b(?:immediately|urgent)\b", re.IGNORECASE),
)

# Credential request indicators: explicit requests for secrets, codes, or login verification.
CREDENTIAL_REQUEST_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"\b(?:enter|provide|confirm|reset|verify|submit|share|send|need)\s+(?:your\s+)?(?:password|passcode|pin|otp)\b",
        re.IGNORECASE,
    ),
    re.compile(r"\b(?:one-time\s+password|verification\s+code|security\s+code|2fa\s+code|mfa\s+code)\b", re.IGNORECASE),
    re.compile(r"\b(?:login\s+(?:credentials?|details?)|account\s+password|social\s+security\s+number|ssn)\b", re.IGNORECASE),
)

# Financial request indicators: transfers, gift cards, invoices, or payment demands.
FINANCIAL_REQUEST_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\b(?:wire\s+transfer|bank\s+transfer|ach\s+transfer)\b", re.IGNORECASE),
    re.compile(r"\b(?:gift\s+cards?|itunes\s+card|google\s+play\s+card|steam\s+card)\b", re.IGNORECASE),
    re.compile(r"\b(?:overdue\s+(?:invoice|payment|balance)|past\s+due\s+(?:invoice|payment|balance))\b", re.IGNORECASE),
    re.compile(r"\b(?:send\s+(?:money|funds|payment)|payment\s+required|settle\s+your\s+balance)\b", re.IGNORECASE),
    re.compile(r"\b(?:(?:delivery|processing|handling|service)\s+fee|fee\s+(?:is\s+)?(?:unpaid|required|overdue))\b", re.IGNORECASE),
)

# High-signal suspicious phrases commonly seen in social-engineering lures.
SUSPICIOUS_PHRASE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"\b(?:account|mailbox|profile|access)\s+(?:will\s+be\s+|has\s+been\s+)?(?:suspended|locked|disabled|restricted|terminated)\b",
        re.IGNORECASE,
    ),
    re.compile(r"\bunusual\s+(?:sign-?in|login|activity)\b", re.IGNORECASE),
    re.compile(r"\bverify\s+(?:your\s+)?(?:identity|account)\b", re.IGNORECASE),
    re.compile(r"\bconfirm\s+(?:your\s+)?(?:identity|account\s+details?)\b", re.IGNORECASE),
    re.compile(r"\bsecurity\s+alert\b", re.IGNORECASE),
    re.compile(r"\b(?:claim\s+(?:your\s+|it\s+)?(?:reward|prize|refund)?|you\s+have\s+won)\b", re.IGNORECASE),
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
            if not host_part or host_part.startswith((".", ":")) or (
                not host_part.startswith("[") and ".." in host_part
            ):
                continue
        elif candidate.lower().startswith("www."):
            host_part = candidate.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
            if (
                len(host_part) <= 4
                or host_part[4:].startswith(".")
                or "." not in host_part[4:]
                or ".." in host_part
            ):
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


_MODEL_CACHE_LOCK = threading.Lock()
_MODEL_CACHE: dict[Path, Any] = {}


def reset_model_cache() -> None:
    """Clear all cached message classifier artifacts."""
    with _MODEL_CACHE_LOCK:
        _MODEL_CACHE.clear()


def _resolve_artifact_path(artifact_path: str | Path | None) -> Path:
    """Resolve explicit, env-configured, or default model artifact path."""
    if artifact_path is not None:
        candidate = Path(artifact_path)
    else:
        env_path = os.getenv("PHISHGUARD_MESSAGE_MODEL_PATH", "").strip()
        candidate = Path(env_path) if env_path else DEFAULT_MODEL_ARTIFACT_PATH
        if not candidate.is_absolute() and not candidate.exists():
            backend_relative = Path(__file__).resolve().parents[2] / candidate
            if backend_relative.exists():
                candidate = backend_relative
    return candidate.expanduser().resolve(strict=False)


def _load_model(artifact_path: str | Path | None = None) -> Any:
    """Load and cache the fitted message classifier artifact from disk."""
    resolved = _resolve_artifact_path(artifact_path)
    with _MODEL_CACHE_LOCK:
        if resolved in _MODEL_CACHE:
            return _MODEL_CACHE[resolved]

        if not resolved.is_file():
            raise FileNotFoundError(f"Message model artifact not found: {resolved}")

        loaded = joblib.load(resolved)
        model = (
            loaded.get("pipeline") or loaded.get("model")
            if isinstance(loaded, dict)
            else loaded
        )
        if model is None or (not hasattr(model, "predict_proba") and not hasattr(model, "predict")):
            raise TypeError(
                f"Message model artifact at {resolved} does not expose predict_proba or predict."
            )

        _MODEL_CACHE[resolved] = model
        return model


def _normalize_model_label(raw_label: Any) -> ModelLabel:
    """Map classifier class labels to the canonical 'phishing' or 'legitimate' literals."""
    if isinstance(raw_label, bool):
        return "phishing" if raw_label else "legitimate"
    if isinstance(raw_label, int):
        if raw_label == 1:
            return "phishing"
        if raw_label == 0:
            return "legitimate"

    label_str = str(raw_label).strip().lower()
    if label_str in {"phishing", "spam", "malicious", "1", "true"}:
        return "phishing"
    if label_str in {"legitimate", "ham", "benign", "safe", "0", "false"}:
        return "legitimate"
    raise ValueError(f"Unsupported model class label: {raw_label!r}")


def _predict_message(model: Any, text: str) -> tuple[ModelLabel, float]:
    """Run offline classifier inference on sanitized text and return (label, confidence)."""
    if hasattr(model, "predict_proba"):
        proba_rows = model.predict_proba([text])
        if len(proba_rows) == 0:
            raise ValueError("Model predict_proba returned an empty result.")
        probs = [float(p) for p in proba_rows[0]]
        if not probs:
            raise ValueError("Model predict_proba returned an empty probability vector.")

        classes = getattr(model, "classes_", None)
        if classes is not None:
            class_list = list(classes)
            if len(class_list) != len(probs):
                raise ValueError(
                    f"Model classes_ length ({len(class_list)}) does not match probabilities ({len(probs)})."
                )
        elif len(probs) == 2:
            class_list = ["legitimate", "phishing"]
        else:
            raise ValueError("Model artifact must expose classes_ alongside predict_proba.")

        best_idx = max(range(len(probs)), key=lambda idx: probs[idx])
        confidence = max(0.0, min(1.0, float(probs[best_idx])))
        return _normalize_model_label(class_list[best_idx]), confidence

    predicted = model.predict([text])
    if len(predicted) == 0:
        raise ValueError("Model predict returned an empty result.")
    return _normalize_model_label(predicted[0]), 1.0


def _new_evidence_id() -> str:
    """Generate a unique identifier for an evidence item."""
    return f"ev_{uuid.uuid4().hex[:12]}"


def _evidence_item(
    *,
    signal_type: str,
    title: str,
    description: str,
    severity: SeverityLevel,
) -> dict[str, Any]:
    """Build a schema-compatible evidence record."""
    return {
        "id": _new_evidence_id(),
        "type": signal_type,
        "title": title,
        "description": description,
        "severity": severity,
        "source": ANALYZER_SOURCE,
    }


def _build_evidence(features: MessageFeatures) -> list[dict[str, Any]]:
    """Build non-conclusive, explainable evidence items from rule-extracted features."""
    items: list[dict[str, Any]] = []

    if features.urgency_detected:
        items.append(
            _evidence_item(
                signal_type="urgency_language",
                title="Urgency or Time-Pressure Language Detected",
                description=(
                    "The message contains urgency or time-pressure phrasing, which is a "
                    "common social-engineering indicator used to rush recipients; this "
                    "indicator alone does not confirm phishing."
                ),
                severity="medium",
            )
        )

    if features.credential_request_detected:
        items.append(
            _evidence_item(
                signal_type="credential_request",
                title="Credential or Verification Code Request Detected",
                description=(
                    "The message requests passwords, PINs, or one-time verification codes. "
                    "Credential harvesting is a high-risk phishing indicator that requires "
                    "careful verification of the sender."
                ),
                severity="high",
            )
        )

    if features.financial_request_detected:
        items.append(
            _evidence_item(
                signal_type="financial_request",
                title="Financial or Payment Request Language Detected",
                description=(
                    "The message mentions wire transfers, gift cards, fees, or overdue "
                    "payments, which is a common financial lure indicator; legitimate "
                    "billing notices can share similar phrasing."
                ),
                severity="medium",
            )
        )

    if features.suspicious_phrases:
        matched_summary = ", ".join(features.suspicious_phrases)
        items.append(
            _evidence_item(
                signal_type="suspicious_phrases",
                title="Suspicious Social-Engineering Phrases Detected",
                description=(
                    f"Matched suspicious phrase indicator(s): {matched_summary}. "
                    "These phrases are common pretext indicators and do not "
                    "independently establish phishing."
                ),
                severity="medium",
            )
        )

    if features.embedded_urls:
        url_summary = ", ".join(features.embedded_urls)
        items.append(
            _evidence_item(
                signal_type="embedded_urls",
                title="Embedded URL(s) Extracted from Message",
                description=(
                    f"Extracted {len(features.embedded_urls)} embedded URL indicator(s) "
                    f"without fetching or resolving destinations: {url_summary}."
                ),
                severity="low",
            )
        )

    return items


def analyze_message(
    text: Any,
    artifact_path: str | Path | None = None,
) -> dict[str, Any]:
    """Run offline rule extraction and TF-IDF + LogisticRegression inference on message text."""
    clean_text = _safe_text(text)
    features = extract_message_features(clean_text)
    model = _load_model(artifact_path=artifact_path)
    model_prediction, model_confidence = _predict_message(model, clean_text)
    evidence = _build_evidence(features)

    return {
        "model_prediction": model_prediction,
        "model_confidence": model_confidence,
        "features": features.to_dict(),
        "evidence": evidence,
        "model_version": MODEL_VERSION,
    }
