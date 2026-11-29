"""Static screenshot analyzer using Tesseract OCR and ImageHash perceptual hashing.

Validates PNG/JPEG uploads up to 5 MB via magic bytes and Pillow (with
decompression-bomb and dimension guards), extracts visible text via Tesseract
OCR (degrading gracefully with a `limitations` entry if Tesseract is missing),
computes perceptual hash (`phash`) similarity against curated `brand_assets`,
and routes extracted text/URLs into brand, message, and Phishing DNA pipelines.
Visual similarity is strictly a supporting indicator and extracted URLs are
never fetched or visited.
"""

from __future__ import annotations

import io
import logging
import uuid
import warnings
from collections.abc import Sequence
from pathlib import Path
from typing import Any, Literal

import imagehash
import numpy as np
import pytesseract
from PIL import Image, ImageOps, UnidentifiedImageError
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import Brand, BrandAsset
from app.schemas.threat import (
    AttackerIntentHypothesis,
    AttackGraph,
    EvidenceItem,
    PhishingDNAReport,
    ThreatExplanation,
)
from app.services.attack_chain import correlate_attack_chain
from app.services.brand_analyzer import analyze_brand, load_brand_records
from app.services.gemini_explainer import generate_gemini_explanation
from app.services.message_analyzer import (
    _build_message_evidence,
    analyze_message,
    extract_message_features,
    extract_urls,
    to_threat_evidence_items,
)
from app.services.risk_engine import compute_risk_assessment
from app.services.url_analyzer import UrlValidationError, analyze_url

logger = logging.getLogger(__name__)

MAX_SCREENSHOT_BYTES = 5 * 1024 * 1024  # 5 MB
MAX_SCREENSHOT_PIXELS = 25_000_000  # 25 MP decompression-bomb guard
MAX_SCREENSHOT_DIMENSION = 10_000
_PNG_MAGIC = b"\x89PNG\r\n\x1a\n"
_JPEG_MAGIC = b"\xff\xd8\xff"
DEFAULT_PHASH_THRESHOLD = 10

_BRAND_ASSET_PHASH_CACHE: dict[str, tuple[float, imagehash.ImageHash]] = {}
_RAPIDOCR_ENGINE: Any = None


class ScreenshotValidationError(ValueError):
    """Raised when uploaded screenshot fails size, dimension, or PNG/JPEG validation."""


class ScreenshotTooLargeError(ScreenshotValidationError):
    """Raised when uploaded screenshot exceeds 5 MB."""


class ScreenshotAnalysisResponse(BaseModel):
    """Response payload for `POST /api/analyze/screenshot`."""

    image_format: Literal["png", "jpeg"]
    phash_hex: str
    ocr_status: Literal["available", "unavailable"]
    extracted_urls: list[str] = Field(default_factory=list)
    image_dimensions: dict[str, int] | None = None
    ocr_excerpt: str | None = None
    message_indicators: dict[str, Any] | None = None
    phash_match: dict[str, Any] | None = None
    report: PhishingDNAReport


def validate_screenshot_bytes(
    image_bytes: bytes,
    *,
    max_bytes: int = MAX_SCREENSHOT_BYTES,
    max_pixels: int = MAX_SCREENSHOT_PIXELS,
    max_dimension: int = MAX_SCREENSHOT_DIMENSION,
) -> tuple[Literal["png", "jpeg"], Image.Image]:
    """Validate PNG/JPEG magic bytes, enforce 5 MB & dimension caps, and open Pillow Image."""
    if not image_bytes:
        raise ScreenshotValidationError("Uploaded screenshot file is empty.")
    if len(image_bytes) > max_bytes:
        raise ScreenshotTooLargeError(
            f"Uploaded screenshot exceeds maximum allowed size of {max_bytes} bytes (5 MB)."
        )

    if image_bytes.startswith(_PNG_MAGIC):
        detected_fmt: Literal["png", "jpeg"] = "png"
    elif image_bytes.startswith(_JPEG_MAGIC):
        detected_fmt = "jpeg"
    else:
        raise ScreenshotValidationError(
            "Invalid image format: only PNG and JPEG files (verified by magic bytes) are accepted."
        )

    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", Image.DecompressionBombWarning)
            img = Image.open(io.BytesIO(image_bytes))
            width, height = img.size
            if width <= 0 or height <= 0:
                raise ScreenshotValidationError("Uploaded image has invalid dimensions.")
            if width > max_dimension or height > max_dimension or (width * height) > max_pixels:
                raise ScreenshotValidationError(
                    f"Image dimensions ({width}x{height}) exceed safe processing limits."
                )
            img.load()
            rgb_img = img if img.mode == "RGB" else img.convert("RGB")
    except Image.DecompressionBombWarning as exc:
        raise ScreenshotValidationError(
            "Image exceeds safe pixel decompression limits."
        ) from exc
    except Image.DecompressionBombError as exc:
        raise ScreenshotValidationError(
            "Image exceeds safe pixel decompression limits."
        ) from exc
    except ScreenshotValidationError:
        raise
    except (UnidentifiedImageError, OSError, ValueError) as exc:
        raise ScreenshotValidationError(
            "Image header matched PNG/JPEG magic bytes, but Pillow failed to decode pixel data."
        ) from exc

    return detected_fmt, rgb_img


def _prepare_ocr_image(pil_image: Image.Image) -> Image.Image:
    """Apply safe grayscale, contrast, and gentle upscaling for small screenshots."""
    gray = pil_image.convert("L")
    w, h = gray.size
    if w < 900 and h < 900 and (w * 2) <= MAX_SCREENSHOT_DIMENSION and (h * 2) <= MAX_SCREENSHOT_DIMENSION:
        gray = gray.resize((w * 2, h * 2), Image.Resampling.BICUBIC)
    return ImageOps.autocontrast(gray, cutoff=1)


def _run_rapidocr_fallback(pil_image: Image.Image) -> str | None:
    """Run local offline RapidOCR ONNX fallback when Tesseract binary is missing."""
    global _RAPIDOCR_ENGINE
    try:
        from rapidocr_onnxruntime import RapidOCR
    except ImportError:
        return None

    try:
        if _RAPIDOCR_ENGINE is None:
            _RAPIDOCR_ENGINE = RapidOCR()
        result, _ = _RAPIDOCR_ENGINE(np.array(pil_image))
        if not result:
            return ""
        lines = [str(item[1]).strip() for item in result if len(item) >= 2 and str(item[1]).strip()]
        return "\n".join(lines).strip()
    except Exception as exc:  # noqa: BLE001 - graceful OCR fallback
        logger.warning("RapidOCR fallback failed (%s).", type(exc).__name__)
        return None


def extract_ocr_text(
    pil_image: Image.Image,
) -> tuple[str, Literal["available", "unavailable"], list[str]]:
    """Run Tesseract OCR on preprocessed image, falling back to local RapidOCR if missing."""
    ocr_ready = _prepare_ocr_image(pil_image)
    try:
        text = pytesseract.image_to_string(ocr_ready) or ""
        return text.strip(), "available", []
    except (pytesseract.TesseractNotFoundError, FileNotFoundError, OSError) as exc:
        rapid_text = _run_rapidocr_fallback(pil_image)
        if rapid_text is not None:
            return (
                rapid_text,
                "available",
                [
                    "Tesseract OCR binary was unavailable; local offline RapidOCR was used for text extraction."
                ],
            )
        logger.warning("Tesseract OCR binary unavailable (%s); skipping OCR.", type(exc).__name__)
        return (
            "",
            "unavailable",
            [
                "Tesseract OCR binary is unavailable in this environment; screenshot text extraction was skipped."
            ],
        )
    except pytesseract.TesseractError as exc:
        logger.warning("Tesseract OCR failed (%s); skipping OCR.", type(exc).__name__)
        return (
            "",
            "unavailable",
            [
                f"Tesseract OCR failed ({type(exc).__name__}); screenshot text extraction was skipped."
            ],
        )


def _load_curated_brand_phashes(
    session: Session | None = None,
    reference_phashes: Sequence[tuple[str, str]] | None = None,
) -> list[tuple[str, imagehash.ImageHash]]:
    """Load curated brand perceptual hashes from explicit pairs or cached `brand_assets`."""
    loaded: list[tuple[str, imagehash.ImageHash]] = []
    for brand_name, hex_hash in reference_phashes or ():
        try:
            loaded.append((brand_name, imagehash.hex_to_hash(hex_hash)))
        except ValueError as exc:
            logger.debug("Skipping invalid reference phash (%s).", type(exc).__name__)

    if session is not None:
        rows = session.execute(
            select(Brand.name, BrandAsset.storage_path).join(
                BrandAsset, Brand.id == BrandAsset.brand_id
            )
        ).all()
        for brand_name, storage_path in rows:
            if not storage_path:
                continue
            asset_file = Path(storage_path)
            if not asset_file.is_file():
                continue
            cache_key = str(asset_file)
            try:
                mtime = asset_file.stat().st_mtime
                cached = _BRAND_ASSET_PHASH_CACHE.get(cache_key)
                if cached is not None and cached[0] == mtime:
                    loaded.append((brand_name, cached[1]))
                    continue
                with Image.open(asset_file) as ref_img:
                    ref_rgb = ref_img if ref_img.mode == "RGB" else ref_img.convert("RGB")
                    ref_hash = imagehash.phash(ref_rgb)
                _BRAND_ASSET_PHASH_CACHE[cache_key] = (mtime, ref_hash)
                loaded.append((brand_name, ref_hash))
            except (OSError, ValueError) as exc:
                logger.debug("Skipping unreadable brand asset (%s).", type(exc).__name__)

    return loaded


def _safe_ocr_excerpt(ocr_text: str, max_len: int = 320) -> str | None:
    """Return a compact single-line excerpt of OCR text for UI display."""
    compact = " ".join(ocr_text.split())
    if not compact:
        return None
    if len(compact) <= max_len:
        return compact
    return f"{compact[: max_len - 3].rstrip()}..."


def analyze_screenshot_bytes(
    image_bytes: bytes,
    *,
    session: Session | None = None,
    reference_phashes: Sequence[tuple[str, str]] | None = None,
    phash_threshold: int = DEFAULT_PHASH_THRESHOLD,
    max_bytes: int = MAX_SCREENSHOT_BYTES,
) -> ScreenshotAnalysisResponse:
    """Validate screenshot, run OCR + pHash similarity, and build PhishingDNAReport."""
    image_format, pil_img = validate_screenshot_bytes(image_bytes, max_bytes=max_bytes)
    image_dimensions = {"width": pil_img.width, "height": pil_img.height}
    computed_phash = imagehash.phash(pil_img)
    phash_hex = str(computed_phash)

    ocr_text, ocr_status, extra_limitations = extract_ocr_text(pil_img)
    if ocr_status == "available" and not ocr_text:
        extra_limitations.append(
            "OCR ran on the screenshot, but no readable text was detected; "
            "an empty OCR result does not prove the screenshot is safe."
        )

    raw_extracted_urls = extract_urls(ocr_text) if ocr_text else []
    evidence: list[EvidenceItem] = []

    # 1. Perceptual hash comparison against curated brand_assets
    curated_phashes = _load_curated_brand_phashes(session, reference_phashes)
    suspected_brand: str | None = None
    phash_match_info: dict[str, Any] = {
        "matched": False,
        "brand": None,
        "distance": None,
        "threshold": phash_threshold,
        "references_checked": len(curated_phashes),
    }
    if not curated_phashes:
        extra_limitations.append(
            "No local curated brand_assets reference images/phashes were available for visual similarity comparison."
        )
    else:
        best_match: tuple[str, int] | None = None
        for brand_name, ref_hash in curated_phashes:
            dist = int(computed_phash - ref_hash)
            if dist <= phash_threshold and (best_match is None or dist < best_match[1]):
                best_match = (brand_name, dist)

        if best_match is not None:
            matched_brand, hamming_dist = best_match
            suspected_brand = matched_brand
            phash_match_info.update(
                {
                    "matched": True,
                    "brand": matched_brand,
                    "distance": hamming_dist,
                }
            )
            similarity_weight = round(max(0.30, 0.70 - (hamming_dist * 0.04)), 3)
            evidence.append(
                EvidenceItem(
                    id=f"ev_{uuid.uuid4().hex[:12]}",
                    source="screenshot",
                    category="visual_phash_similarity",
                    detail=(
                        f"Screenshot perceptual hash (pHash) is within Hamming distance {hamming_dist} "
                        f"of curated '{matched_brand}' asset. Visual similarity is strictly a supporting "
                        "indicator only (not a custom vision model or definitive proof of impersonation)."
                    ),
                    weight=similarity_weight,
                    indicator_only=True,
                )
            )

    # 2. Static URL normalization, deduplication, and multi-URL analysis
    normalized_urls: list[str] = []
    seen_url_keys: set[str] = set()
    url_analyses = []
    for raw_url in raw_extracted_urls[:5]:
        try:
            res = analyze_url(raw_url)
        except UrlValidationError:
            continue
        norm = res.normalized_url
        if norm not in seen_url_keys:
            seen_url_keys.add(norm)
            normalized_urls.append(norm)
            url_analyses.append(res)

    if len(raw_extracted_urls) > 5:
        extra_limitations.append(
            f"OCR detected {len(raw_extracted_urls)} URLs; static analysis was capped at the first 5 unique URLs."
        )

    seen_url_ev_keys: set[tuple[str, str]] = set()
    primary_url_analysis = url_analyses[0] if url_analyses else None
    highest_url_score = -1
    for res in url_analyses:
        score_val = res.risk_score if res.risk_score is not None else 0
        if score_val > highest_url_score:
            highest_url_score = score_val
            primary_url_analysis = res
        for ev in res.evidence:
            key = (ev.type, ev.description)
            if key in seen_url_ev_keys:
                continue
            seen_url_ev_keys.add(key)
            evidence.append(
                EvidenceItem(
                    id=ev.id,
                    source="url",
                    category=ev.type,
                    detail=ev.description,
                    weight=0.45 if ev.severity in {"medium", "high"} else 0.25,
                    indicator_only=True,
                )
            )

    primary_url = primary_url_analysis.normalized_url if primary_url_analysis else None
    if len(normalized_urls) > 1:
        extra_limitations.append(
            f"Analyzed {len(normalized_urls)} unique URLs extracted from OCR text without visiting destinations."
        )

    # 3. Message & Brand signal extraction on OCR text / extracted URLs
    message_indicators: dict[str, Any] | None = None
    model_probabilities: dict[str, float | None] = {}
    if ocr_text:
        try:
            msg_res = analyze_message(ocr_text)
        except FileNotFoundError:
            msg_feats_obj = extract_message_features(ocr_text)
            msg_res = {
                "model_prediction": None,
                "model_confidence": None,
                "phishing_probability": None,
                "model_available": False,
                "features": msg_feats_obj.to_dict(),
                "evidence": _build_message_evidence(msg_feats_obj),
                "model_version": "rule-fallback",
            }
        feats_dict = msg_res.get("features") or {}
        message_indicators = {
            "urgency_detected": bool(feats_dict.get("urgency_detected", False)),
            "credential_request_detected": bool(
                feats_dict.get("credential_request_detected", False)
            ),
            "financial_request_detected": bool(
                feats_dict.get("financial_request_detected", False)
            ),
            "suspicious_phrases": list(feats_dict.get("suspicious_phrases") or []),
        }
        msg_ev = to_threat_evidence_items(msg_res.get("evidence") or [])
        evidence.extend(msg_ev)

        if msg_res.get("model_available"):
            prob = msg_res.get("phishing_probability")
            model_probabilities["message_phishing_probability"] = prob
            if (
                msg_res.get("model_prediction") == "phishing"
                and isinstance(prob, (int, float))
                and prob >= 0.65
            ):
                evidence.append(
                    EvidenceItem(
                        id=f"ev_{uuid.uuid4().hex[:12]}",
                        source="message",
                        category="ml_phishing_classifier",
                        detail=(
                            f"Offline message ML classifier ({msg_res.get('model_version', 'v2')}) "
                            f"scored OCR text phishing probability at {float(prob):.2f} "
                            "(supporting indicator only)."
                        ),
                        weight=min(0.45, 0.25 + (float(prob) - 0.5) * 0.4),
                        indicator_only=True,
                    )
                )

        if normalized_urls:
            seen_brand_keys: set[tuple[str, str]] = set()
            for idx, target_url in enumerate(normalized_urls):
                brand_ev = analyze_brand(
                    target_url,
                    extracted_text=ocr_text if idx == 0 else None,
                    session=session,
                )
                for bev in brand_ev:
                    bkey = (bev.category, bev.detail)
                    if bkey not in seen_brand_keys:
                        seen_brand_keys.add(bkey)
                        evidence.append(bev)
        else:
            lowered_ocr = ocr_text.lower()
            for rec in load_brand_records(session):
                if any(kw in lowered_ocr for kw in rec.keywords):
                    if suspected_brand is None:
                        suspected_brand = rec.name
                    evidence.append(
                        EvidenceItem(
                            id=f"ev_{uuid.uuid4().hex[:12]}",
                            source="brand",
                            category="ocr_brand_reference",
                            detail=(
                                f"OCR text references '{rec.name}'. Brand mention in screenshot text "
                                "is a supporting indicator only and not definitive proof of impersonation."
                            ),
                            weight=0.35,
                            indicator_only=True,
                        )
                    )
                    break

    # 4. Correlate attack chain & compute deterministic risk/confidence
    ocr_only_ev = [ev for ev in evidence if ev.source == "screenshot"]
    brand_only_ev = [ev for ev in evidence if ev.source == "brand"]
    chain = correlate_attack_chain(
        url=primary_url,
        url_analysis=primary_url_analysis,
        brand_evidence=brand_only_ev,
        ocr_evidence=ocr_only_ev,
        ocr_text=ocr_text or None,
    )
    if suspected_brand is None and chain.detected_brands:
        suspected_brand = chain.detected_brands[0]

    checked = ["screenshot"]
    if ocr_status == "available":
        checked.append("brand")
        if normalized_urls:
            checked.append("url")
    skipped = [ch for ch in ("url", "message", "qr") if ch not in checked]

    risk_res = compute_risk_assessment(
        evidence,
        checked_channels=checked,
        skipped_channels=skipped,
        external_reputation_status="not_checked",
        extra_limitations=extra_limitations,
    )
    intent_model = AttackerIntentHypothesis.model_validate(chain.attacker_intent)
    explanation_res = generate_gemini_explanation(
        risk_score=risk_res.risk_score,
        severity=risk_res.severity,
        confidence_score=risk_res.confidence_score,
        confidence_level=risk_res.confidence_level,
        evidence=evidence,
        attacker_intent=intent_model,
        limitations=risk_res.limitations,
        attack_graph=chain.attack_graph,
    )

    if ocr_status == "unavailable" and not evidence:
        classification = "inconclusive"
    elif risk_res.risk_score >= 65:
        classification = "likely_phishing"
    elif risk_res.risk_score >= 30:
        classification = "suspicious"
    else:
        classification = "low_risk_or_benign"
    source_provenance = [
        "screenshot_phash",
        f"ocr:{ocr_status}",
        *(["url_static_analyzer"] if normalized_urls else []),
        *(["brand_analyzer"] if "brand" in checked else []),
        "attack_chain_correlator",
        "risk_engine",
        f"explainer:{explanation_res.generation_mode}",
    ]
    executive_summary = (
        f"{explanation_res.headline} "
        f"(Risk {risk_res.risk_score}/100 [{risk_res.severity}], "
        f"Confidence {risk_res.confidence_level} [{risk_res.confidence_score:.2f}], "
        f"Evidence quality: {risk_res.evidence_quality})."
    )

    report = PhishingDNAReport(
        incident_id=f"inc_{uuid.uuid4().hex[:16]}",
        executive_summary=executive_summary,
        risk_score=risk_res.risk_score,
        severity=risk_res.severity,
        confidence_score=risk_res.confidence_score,
        confidence_level=risk_res.confidence_level,
        evidence_quality=risk_res.evidence_quality,
        threat_classification=classification,
        model_probabilities=model_probabilities,
        suspected_brand=suspected_brand,
        evidence=evidence,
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

    return ScreenshotAnalysisResponse(
        image_format=image_format,
        phash_hex=phash_hex,
        ocr_status=ocr_status,
        extracted_urls=normalized_urls,
        image_dimensions=image_dimensions,
        ocr_excerpt=_safe_ocr_excerpt(ocr_text) if ocr_text else None,
        message_indicators=message_indicators,
        phash_match=phash_match_info,
        report=report,
    )
