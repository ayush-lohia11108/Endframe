"""Integrated message scanning orchestrator: ML + rules + embedded URLs + risk engine."""

from __future__ import annotations

import uuid
from pathlib import Path
from typing import Any, Literal

from app.schemas.analysis import (
    MAX_MESSAGE_LENGTH,
    EvidenceItem,
    InspectedUrlSummary,
    MessageAnalysisResponse,
    MessageFeaturesSchema,
)
from app.services.message_analyzer import ANALYZER_SOURCE, analyze_message
from app.services.risk_engine import assess_message_risk
from app.services.url_analyzer import UrlValidationError, analyze_url

MAX_TXT_UPLOAD_BYTES = 1024 * 1024  # 1 MB per PRD upload limits

_DISALLOWED_BINARY_PREFIXES: tuple[bytes, ...] = (
    b"%PDF-",
    b"PK\x03\x04",
    b"\x89PNG\r\n\x1a\n",
    b"\xff\xd8\xff",
    b"GIF87a",
    b"GIF89a",
    b"\x7fELF",
    b"MZ",
)

_ALLOWED_UPLOAD_CONTENT_TYPES: frozenset[str] = frozenset(
    {
        "",
        "text/plain",
        "application/octet-stream",
    }
)


class MessageValidationError(ValueError):
    """Raised when submitted message text or .txt upload fails validation."""


def validate_txt_upload(
    *,
    filename: str | None,
    content: bytes,
    content_type: str | None = None,
) -> str:
    """Validate a .txt file upload by size, extension, MIME type, and raw bytes."""
    if not content:
        raise MessageValidationError("Uploaded .txt file must not be empty.")
    if len(content) > MAX_TXT_UPLOAD_BYTES:
        raise MessageValidationError(
            f"Uploaded file exceeds maximum allowed size of {MAX_TXT_UPLOAD_BYTES} bytes (1 MB)."
        )

    if filename:
        suffix = Path(filename).suffix.lower()
        if suffix != ".txt":
            raise MessageValidationError(
                f"Unsupported file extension '{suffix or '(none)'}'. Only .txt uploads are supported."
            )

    normalized_mime = (content_type or "").split(";", 1)[0].strip().lower()
    if normalized_mime and normalized_mime not in _ALLOWED_UPLOAD_CONTENT_TYPES:
        raise MessageValidationError(
            f"Unsupported upload content type '{normalized_mime}'. Only plain text (.txt) files are allowed."
        )

    if b"\x00" in content or content.startswith(_DISALLOWED_BINARY_PREFIXES):
        raise MessageValidationError(
            "Uploaded file content appears to be binary or an unsupported format rather than plain text."
        )

    try:
        decoded = content.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise MessageValidationError(
            "Uploaded .txt file must be valid UTF-8 plain text."
        ) from exc

    stripped = decoded.strip()
    if not stripped:
        raise MessageValidationError("Uploaded .txt file contains no readable text.")
    return stripped


def _new_evidence_id() -> str:
    return f"ev_{uuid.uuid4().hex[:12]}"


def _build_recommendations(
    *,
    risk_level: str,
    features: dict[str, Any],
    inspected_urls: list[InspectedUrlSummary],
) -> list[str]:
    """Generate clear, non-alarmist protective recommendations."""
    recommendations = [
        "Treat automated indicators as supporting signals rather than definitive proof.",
    ]
    if risk_level in {"Medium Risk", "High Risk", "Critical"}:
        recommendations.append(
            "Do not reply with passwords, PINs, OTPs, or payment details before verifying via an independent official channel."
        )
    if inspected_urls:
        recommendations.append(
            "Do not click or open embedded links directly; inspect the registered domain independently first."
        )
    if features.get("financial_request_detected"):
        recommendations.append(
            "Verify any invoice, fee, or transfer request out-of-band using a known trusted phone number or billing portal."
        )
    return recommendations


def _build_limitations(*, input_source: Literal["text", "txt_upload"]) -> list[str]:
    """Return transparent scope and capability limitations."""
    limitations = [
        "Analysis is purely offline and static; embedded URLs are not visited, resolved via DNS, or checked against live external reputation APIs.",
        "The baseline TF-IDF + Logistic Regression model is trained on a small English-only MVP corpus and serves only as a supporting signal.",
    ]
    if input_source == "txt_upload":
        limitations.append(
            "Only plain UTF-8 .txt uploads (up to 1 MB) are supported; .eml and PDF attachments are out of scope."
        )
    return limitations


def scan_message(
    text: str,
    *,
    input_source: Literal["text", "txt_upload"] = "text",
    filename: str | None = None,
    artifact_path: str | Path | None = None,
) -> MessageAnalysisResponse:
    """Analyze message text, inspect embedded URLs via analyze_url, and score risk."""
    if not isinstance(text, str):
        raise MessageValidationError("Message text must be a string.")
    if len(text) > MAX_MESSAGE_LENGTH:
        raise MessageValidationError(
            f"Message exceeds maximum allowed length of {MAX_MESSAGE_LENGTH} characters."
        )
    clean_text = text.strip()
    if not clean_text:
        raise MessageValidationError("Message text must not be empty.")

    ml_and_rule_result = analyze_message(clean_text, artifact_path=artifact_path)
    features_dict: dict[str, Any] = ml_and_rule_result["features"]
    merged_evidence: list[EvidenceItem] = [
        EvidenceItem(**item) for item in ml_and_rule_result["evidence"]
    ]

    inspected_urls: list[InspectedUrlSummary] = []
    url_signal_types: set[str] = set()
    malformed_url_count = 0

    for raw_url in features_dict.get("embedded_urls", []):
        try:
            url_res = analyze_url(raw_url)
            for ev in url_res.evidence:
                url_signal_types.add(ev.type)
                merged_evidence.append(
                    EvidenceItem(
                        id=ev.id,
                        type=ev.type,
                        title=f"{ev.title} ({url_res.hostname})",
                        description=f"In embedded URL '{url_res.normalized_url}': {ev.description}",
                        severity=ev.severity,
                        source=ev.source,
                    )
                )
            inspected_urls.append(
                InspectedUrlSummary(
                    raw_url=raw_url,
                    normalized_url=url_res.normalized_url,
                    hostname=url_res.hostname,
                    valid=True,
                    features=url_res.features,
                    evidence=url_res.evidence,
                    error=None,
                )
            )
        except UrlValidationError as exc:
            malformed_url_count += 1
            malformed_item = EvidenceItem(
                id=_new_evidence_id(),
                type="malformed_embedded_url",
                title="Malformed Embedded URL Candidate",
                description=(
                    f"Extracted URL candidate '{raw_url}' failed static URL validation "
                    f"({exc}); malformed link formatting can be an obfuscation indicator."
                ),
                severity="low",
                source=ANALYZER_SOURCE,
            )
            merged_evidence.append(malformed_item)
            inspected_urls.append(
                InspectedUrlSummary(
                    raw_url=raw_url,
                    normalized_url=None,
                    hostname=None,
                    valid=False,
                    features=None,
                    evidence=[malformed_item],
                    error=str(exc),
                )
            )

    model_prediction = ml_and_rule_result["model_prediction"]
    model_confidence = float(ml_and_rule_result["model_confidence"])

    if model_prediction == "phishing":
        merged_evidence.append(
            EvidenceItem(
                id=_new_evidence_id(),
                type="ml_classifier_signal",
                title="TF-IDF Classifier Phishing Indicator",
                description=(
                    f"The baseline TF-IDF + Logistic Regression model scored this text as "
                    f"'phishing' with confidence {model_confidence:.2f}. ML output is a "
                    "supporting indicator only and is combined with deterministic rules."
                ),
                severity="medium" if model_confidence >= 0.75 else "low",
                source=ANALYZER_SOURCE,
            )
        )

    risk = assess_message_risk(
        model_prediction=model_prediction,
        model_confidence=model_confidence,
        features=features_dict,
        url_signal_types=url_signal_types,
        malformed_url_count=malformed_url_count,
    )

    return MessageAnalysisResponse(
        scan_id=f"scan_{uuid.uuid4().hex[:16]}",
        scan_type="message",
        input_source=input_source,
        filename=filename,
        text_length=len(clean_text),
        model_prediction=model_prediction,
        model_confidence=model_confidence,
        model_version=ml_and_rule_result["model_version"],
        features=MessageFeaturesSchema(**features_dict),
        inspected_urls=inspected_urls,
        risk_score=risk.risk_score,
        risk_level=risk.risk_level,
        classification=risk.classification,
        score_breakdown=risk.score_breakdown,
        evidence=merged_evidence,
        recommendations=_build_recommendations(
            risk_level=risk.risk_level,
            features=features_dict,
            inspected_urls=inspected_urls,
        ),
        limitations=_build_limitations(input_source=input_source),
    )
