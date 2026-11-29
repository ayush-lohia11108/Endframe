"""Static QR image validation, OpenCV decoding, and Phishing DNA analysis.

Validates PNG/JPG magic bytes server-side (<= 5 MB), decodes QR payloads with
OpenCV `QRCodeDetector`, classifies URL vs non-URL text payloads, and runs
offline URL + Brand + Attack Chain + Risk Engine + Explainer pipelines.
NEVER fetches or opens decoded QR destinations.
"""

from __future__ import annotations

import re
import uuid
from typing import Any, Literal

import cv2
import numpy as np
from pydantic import BaseModel, Field

from app.db.seed_brands import BRAND_SEEDS
from app.schemas.threat import (
    AttackerIntentHypothesis,
    AttackGraph,
    EvidenceItem,
    PhishingDNAReport,
    ThreatExplanation,
)
from app.services.attack_chain import correlate_attack_chain
from app.services.brand_analyzer import analyze_brand
from app.services.gemini_explainer import generate_gemini_explanation
from app.services.risk_engine import compute_risk_assessment
from app.services.url_analyzer import UrlValidationError, analyze_url

MAX_QR_IMAGE_BYTES = 5 * 1024 * 1024  # 5 MB
_PNG_MAGIC = b"\x89PNG\r\n\x1a\n"
_JPEG_MAGIC = b"\xff\xd8\xff"

_HTTP_URL_RE = re.compile(r"^(?:https?://|www\.)\S+$", re.IGNORECASE)
_DANGEROUS_SCHEME_RE = re.compile(r"^(?:javascript|data|file|vbscript):", re.IGNORECASE)
_GENERIC_URI_RE = re.compile(r"^[a-z][a-z0-9+.-]{1,20}:", re.IGNORECASE)
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")

QrPayloadCategory = Literal[
    "http_url",
    "dangerous_uri",
    "upi_payment",
    "wifi_config",
    "vcard",
    "mailto",
    "telephone",
    "other_uri",
    "plain_text",
    "malformed_url",
]

_URL_SEVERITY_WEIGHTS: dict[str, float] = {
    "info": 0.12,
    "low": 0.28,
    "medium": 0.50,
    "high": 0.78,
}


class QrImageValidationError(ValueError):
    """Raised when uploaded file fails size or PNG/JPEG magic-byte validation."""


class QrImageTooLargeError(QrImageValidationError):
    """Raised when uploaded QR image exceeds 5 MB."""


class QrDecodeError(ValueError):
    """Raised when no readable QR code can be decoded from a valid image."""


class QrAnalysisResponse(BaseModel):
    """Response payload for `POST /api/analyze/qr`."""

    image_format: Literal["png", "jpeg"]
    payload_type: Literal["url", "text"]
    payload_category: QrPayloadCategory = "plain_text"
    decoded_payload: str
    report: PhishingDNAReport = Field(
        ..., description="Unified Phishing DNA report for the decoded QR payload."
    )


def validate_qr_image_bytes(
    image_bytes: bytes,
    *,
    max_bytes: int = MAX_QR_IMAGE_BYTES,
) -> tuple[Literal["png", "jpeg"], np.ndarray]:
    """Validate PNG/JPEG magic bytes, enforce size cap, and decode image buffer."""
    if not image_bytes:
        raise QrImageValidationError("Uploaded image file is empty.")
    if len(image_bytes) > max_bytes:
        raise QrImageTooLargeError(
            f"Uploaded image exceeds maximum allowed size of {max_bytes} bytes (5 MB)."
        )

    if image_bytes.startswith(_PNG_MAGIC):
        detected_fmt: Literal["png", "jpeg"] = "png"
    elif image_bytes.startswith(_JPEG_MAGIC):
        detected_fmt = "jpeg"
    else:
        raise QrImageValidationError(
            "Invalid image format: only PNG and JPEG files (verified by magic bytes) are accepted."
        )

    np_buf = np.frombuffer(image_bytes, dtype=np.uint8)
    img = cv2.imdecode(np_buf, cv2.IMREAD_COLOR)
    if img is None or img.size == 0:
        raise QrImageValidationError(
            "Image header matched PNG/JPEG magic bytes, but pixel decoding failed."
        )
    return detected_fmt, img


def _try_detect_qr(detector: cv2.QRCodeDetector, image: np.ndarray) -> str | None:
    """Attempt multi-QR detection first so multiple codes are never silently ignored."""
    ok, decoded_info, _, _ = detector.detectAndDecodeMulti(image)
    if ok and decoded_info is not None:
        non_empty = [str(item).strip() for item in decoded_info if str(item).strip()]
        if len(non_empty) > 1:
            raise QrDecodeError(
                "Multiple QR codes detected in the uploaded image; "
                "please upload an image containing a single QR code."
            )
        if len(non_empty) == 1:
            return non_empty[0]

    decoded_text, _, _ = detector.detectAndDecode(image)
    if decoded_text and decoded_text.strip():
        return decoded_text.strip()
    return None


def decode_qr_from_image(img: np.ndarray) -> str:
    """Decode a QR code payload from an OpenCV image array with quality retries."""
    detector = cv2.QRCodeDetector()

    direct = _try_detect_qr(detector, img)
    if direct is not None:
        return direct

    gray = cv2.cvtColor(img, cv2.COLOR_BGR2GRAY) if len(img.shape) == 3 else img
    padded = cv2.copyMakeBorder(gray, 24, 24, 24, 24, cv2.BORDER_CONSTANT, value=255)
    upscaled = cv2.resize(padded, None, fx=2.0, fy=2.0, interpolation=cv2.INTER_CUBIC)
    _, otsu = cv2.threshold(padded, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)
    _, upscaled_otsu = cv2.threshold(upscaled, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)

    for candidate in (padded, upscaled, otsu, upscaled_otsu):
        decoded = _try_detect_qr(detector, candidate)
        if decoded is not None:
            return decoded

    detected, _ = detector.detect(padded)
    if detected:
        raise QrDecodeError(
            "A QR-like pattern was detected, but its payload could not be decoded. "
            "The image may be damaged, blurry, or not a valid standard QR code."
        )

    raise QrDecodeError("No readable QR code detected in the uploaded image.")


def is_url_payload(payload: str) -> bool:
    """Identify whether a decoded QR payload is an HTTP/HTTPS URL candidate."""
    stripped = payload.strip()
    if any(ch.isspace() for ch in stripped):
        return False
    return bool(_HTTP_URL_RE.match(stripped))


def classify_qr_payload(payload: str) -> QrPayloadCategory:
    """Classify a decoded QR payload into a security-relevant category."""
    stripped = payload.strip()
    lower = stripped.lower()

    if _DANGEROUS_SCHEME_RE.match(lower):
        return "dangerous_uri"
    if lower.startswith("upi://"):
        return "upi_payment"
    if lower.startswith("wifi:"):
        return "wifi_config"
    if lower.startswith("begin:vcard"):
        return "vcard"
    if lower.startswith("mailto:") or _EMAIL_RE.match(stripped):
        return "mailto"
    if lower.startswith("tel:"):
        return "telephone"
    if is_url_payload(stripped):
        return "http_url"
    if not any(ch.isspace() for ch in stripped) and _GENERIC_URI_RE.match(lower):
        return "other_uri"
    return "plain_text"


_NON_URL_METADATA: dict[str, tuple[str, str, float, list[str]]] = {
    "dangerous_uri": (
        "qr_dangerous_uri_scheme",
        (
            "QR code encodes a potentially dangerous URI scheme (e.g., javascript:, data:, or file:) "
            "that can execute scripts or access local resources if opened."
        ),
        0.82,
        [
            "Do NOT open or execute this QR payload in a browser or application.",
            "Treat unexpected script/data/file QR codes as high-risk until verified.",
        ],
    ),
    "upi_payment": (
        "qr_upi_payment_uri",
        "QR code encodes a UPI payment URI. Static inspection cannot verify the merchant or payee identity.",
        0.22,
        [
            "Verify the payee name and amount inside your official banking/UPI app before approving.",
            "Confirm the QR code comes from a trusted physical or official source.",
        ],
    ),
    "wifi_config": (
        "qr_wifi_config_payload",
        "QR code encodes a WiFi network configuration string (raw credentials redacted from external analysis).",
        0.10,
        [
            "Only join WiFi networks from trusted hosts or venues.",
            "Avoid entering sensitive credentials on untrusted public networks.",
        ],
    ),
    "vcard": (
        "qr_vcard_contact_payload",
        "QR code encodes a vCard contact record; no web URL navigation target was detected.",
        0.08,
        [
            "Review contact details carefully before importing into your address book.",
        ],
    ),
    "mailto": (
        "qr_email_payload",
        "QR code encodes an email address or mailto: URI; no web URL navigation target was detected.",
        0.10,
        [
            "Verify the recipient email address before sending any sensitive information.",
        ],
    ),
    "telephone": (
        "qr_telephone_payload",
        "QR code encodes a telephone URI; no web URL navigation target was detected.",
        0.10,
        [
            "Confirm the phone number belongs to an official organization before calling.",
        ],
    ),
    "other_uri": (
        "qr_non_http_uri_scheme",
        "QR code encodes a non-HTTP/HTTPS URI scheme; static web URL analysis does not apply.",
        0.28,
        [
            "Do not launch unfamiliar URI schemes automatically.",
            "Verify which application would handle this URI before proceeding.",
        ],
    ),
    "plain_text": (
        "qr_non_url_payload",
        "QR code contains a non-HTTP/HTTPS plain-text payload; no URL navigation target was detected.",
        0.10,
        [
            "Static QR inspection does not guarantee safety; verify the source of the QR code.",
        ],
    ),
    "malformed_url": (
        "qr_malformed_url_payload",
        "QR code appears to reference a web URL with malformed or unsupported syntax.",
        0.28,
        [
            "Do not open malformed or obfuscated QR links.",
            "Verify the intended destination using an official website or app.",
        ],
    ),
}


def _build_executive_summary(
    headline: str,
    risk_score: int,
    severity: str,
    confidence_level: str,
    confidence_score: float,
    evidence_quality: str,
) -> str:
    return (
        f"{headline} "
        f"(Risk {risk_score}/100 [{severity}], "
        f"Confidence {confidence_level} [{confidence_score:.2f}], "
        f"Evidence quality: {evidence_quality})."
    )


def analyze_qr_bytes(
    image_bytes: bytes,
    *,
    max_bytes: int = MAX_QR_IMAGE_BYTES,
) -> QrAnalysisResponse:
    """Validate PNG/JPEG bytes, decode QR, and run offline Phishing DNA pipeline."""
    image_format, img = validate_qr_image_bytes(image_bytes, max_bytes=max_bytes)
    decoded = decode_qr_from_image(img)
    incident_id = f"inc_{uuid.uuid4().hex[:16]}"
    category = classify_qr_payload(decoded)
    extra_limitations: list[str] = [
        "Static QR inspection does not visit or fetch decoded destinations and cannot guarantee destination safety."
    ]

    if category == "http_url":
        try:
            url_res = analyze_url(decoded)
            normalized_url = url_res.normalized_url
            url_evidence = [
                EvidenceItem(
                    id=ev.id,
                    source="url",
                    category=ev.type,
                    detail=ev.description,
                    weight=_URL_SEVERITY_WEIGHTS.get(ev.severity, 0.25),
                    indicator_only=True,
                )
                for ev in url_res.evidence
            ]
            brand_evidence = analyze_brand(normalized_url)
            qr_ev = EvidenceItem(
                id=f"ev_{uuid.uuid4().hex[:12]}",
                source="qr",
                category="qr_url_payload",
                detail=f"QR code decoded to URL '{normalized_url}' (analyzed statically without fetching).",
                weight=0.08,
                indicator_only=True,
            )
            all_evidence = [qr_ev] + url_evidence + brand_evidence

            chain = correlate_attack_chain(
                url=normalized_url,
                url_analysis=url_res,
                brand_evidence=brand_evidence,
                qr_evidence=[qr_ev],
                qr_text=decoded,
            )
            risk_res = compute_risk_assessment(
                all_evidence,
                checked_channels=["qr", "url", "brand"],
                skipped_channels=["message", "screenshot"],
                external_reputation_status="not_checked",
                extra_limitations=extra_limitations,
            )
            intent_model = AttackerIntentHypothesis.model_validate(chain.attacker_intent)
            explanation_res = generate_gemini_explanation(
                risk_score=risk_res.risk_score,
                severity=risk_res.severity,
                confidence_score=risk_res.confidence_score,
                confidence_level=risk_res.confidence_level,
                evidence=all_evidence,
                attacker_intent=intent_model,
                limitations=risk_res.limitations,
                attack_graph=chain.attack_graph,
            )

            suspected_brand = chain.detected_brands[0] if chain.detected_brands else None
            if suspected_brand is None and brand_evidence:
                detail_blob = " ".join(ev.detail for ev in brand_evidence)
                for seed in BRAND_SEEDS:
                    if f"'{seed.name}'" in detail_blob:
                        suspected_brand = seed.name
                        break
            classification = (
                "likely_phishing"
                if risk_res.risk_score >= 65
                else ("suspicious" if risk_res.risk_score >= 30 else "low_risk_or_benign")
            )
            source_provenance = [
                "qr_opencv_decoder",
                "url_static_analyzer",
                "brand_analyzer",
                "attack_chain_correlator",
                "risk_engine",
                f"explainer:{explanation_res.generation_mode}",
            ]

            report = PhishingDNAReport(
                incident_id=incident_id,
                executive_summary=_build_executive_summary(
                    explanation_res.headline,
                    risk_res.risk_score,
                    risk_res.severity,
                    risk_res.confidence_level,
                    risk_res.confidence_score,
                    risk_res.evidence_quality,
                ),
                risk_score=risk_res.risk_score,
                severity=risk_res.severity,
                confidence_score=risk_res.confidence_score,
                confidence_level=risk_res.confidence_level,
                evidence_quality=risk_res.evidence_quality,
                threat_classification=classification,
                model_probabilities={},
                suspected_brand=suspected_brand,
                evidence=all_evidence,
                attack_graph=AttackGraph.model_validate(chain.attack_graph),
                attacker_intent=intent_model,
                explanation=ThreatExplanation(
                    headline=explanation_res.headline,
                    narrative=explanation_res.narrative,
                    attacker_intent_hypothesis=explanation_res.attacker_intent_summary,
                    recommended_action=" ".join(explanation_res.recommended_actions),
                    confidence_note=explanation_res.confidence_note,
                    generation_mode=explanation_res.generation_mode,
                ),
                recommended_actions=explanation_res.recommended_actions,
                limitations=explanation_res.limitations,
                source_provenance=source_provenance,
                external_reputation_status="not_checked",
            )
            return QrAnalysisResponse(
                image_format=image_format,
                payload_type="url",
                payload_category="http_url",
                decoded_payload=normalized_url,
                report=report,
            )
        except UrlValidationError:
            category = "malformed_url"
        except Exception:  # noqa: BLE001 - intentional fallback when static URL analyzer fails
            category = "malformed_url"
            extra_limitations.append(
                "Static URL analyzer encountered an internal error; partial QR inspection returned."
            )

    ev_cat, ev_detail, ev_weight, category_actions = _NON_URL_METADATA.get(
        category, _NON_URL_METADATA["plain_text"]
    )
    qr_non_url_ev = EvidenceItem(
        id=f"ev_{uuid.uuid4().hex[:12]}",
        source="qr",
        category=ev_cat,
        detail=ev_detail,
        weight=ev_weight,
        indicator_only=True,
    )
    risk_res = compute_risk_assessment(
        [qr_non_url_ev],
        checked_channels=["qr"],
        skipped_channels=["url", "brand", "message", "screenshot"],
        external_reputation_status="not_checked",
        extra_limitations=extra_limitations,
    )
    objective = (
        "potential_script_or_local_execution"
        if category == "dangerous_uri"
        else ("payment_redirection_or_transaction" if category == "upi_payment" else "undetermined_or_benign")
    )
    intent_model = AttackerIntentHypothesis(
        primary_objective=objective,
        supporting_evidence_ids=[qr_non_url_ev.id],
        label="hypothesis_not_proof",
        disclaimer=(
            "Analytical hypothesis inferred from static QR payload inspection; "
            "non-URL payloads are not fetched or executed."
        ),
    )

    graph_nodes: list[dict[str, Any]] = [
        {
            "id": "node_qr_code",
            "type": "qr_code",
            "label": "Uploaded QR Image",
            "evidence_ids": [qr_non_url_ev.id],
            "metadata": {"payload_category": category},
        },
        {
            "id": "node_qr_payload",
            "type": category,
            "label": f"Decoded {category.replace('_', ' ')} payload",
            "evidence_ids": [qr_non_url_ev.id],
            "metadata": {"payload_category": category},
        },
    ]
    graph_edges: list[dict[str, Any]] = [
        {
            "id": f"edge_{uuid.uuid4().hex[:10]}",
            "source": "node_qr_code",
            "target": "node_qr_payload",
            "relation": "decodes_to",
            "evidence_ids": [qr_non_url_ev.id],
        }
    ]
    attack_graph_dict = {"nodes": graph_nodes, "edges": graph_edges}

    explanation_res = generate_gemini_explanation(
        risk_score=risk_res.risk_score,
        severity=risk_res.severity,
        confidence_score=risk_res.confidence_score,
        confidence_level=risk_res.confidence_level,
        evidence=[qr_non_url_ev],
        attacker_intent=intent_model,
        limitations=risk_res.limitations,
        attack_graph=attack_graph_dict,
    )

    if category == "dangerous_uri":
        classification = "likely_phishing" if risk_res.risk_score >= 65 else "suspicious"
    elif category == "malformed_url":
        classification = "inconclusive"
    else:
        classification = "non_url_qr_payload"

    merged_actions = list(dict.fromkeys([*category_actions, *explanation_res.recommended_actions]))
    source_provenance = [
        "qr_opencv_decoder",
        "risk_engine",
        f"explainer:{explanation_res.generation_mode}",
    ]

    report = PhishingDNAReport(
        incident_id=incident_id,
        executive_summary=_build_executive_summary(
            explanation_res.headline,
            risk_res.risk_score,
            risk_res.severity,
            risk_res.confidence_level,
            risk_res.confidence_score,
            risk_res.evidence_quality,
        ),
        risk_score=risk_res.risk_score,
        severity=risk_res.severity,
        confidence_score=risk_res.confidence_score,
        confidence_level=risk_res.confidence_level,
        evidence_quality=risk_res.evidence_quality,
        threat_classification=classification,
        model_probabilities={},
        suspected_brand=None,
        evidence=[qr_non_url_ev],
        attack_graph=AttackGraph.model_validate(attack_graph_dict),
        attacker_intent=intent_model,
        explanation=ThreatExplanation(
            headline=explanation_res.headline,
            narrative=explanation_res.narrative,
            attacker_intent_hypothesis=explanation_res.attacker_intent_summary,
            recommended_action=" ".join(merged_actions),
            confidence_note=explanation_res.confidence_note,
            generation_mode=explanation_res.generation_mode,
        ),
        recommended_actions=merged_actions,
        limitations=explanation_res.limitations,
        source_provenance=source_provenance,
        external_reputation_status="not_checked",
    )
    return QrAnalysisResponse(
        image_format=image_format,
        payload_type="text",
        payload_category=category,
        decoded_payload=decoded,
        report=report,
    )
