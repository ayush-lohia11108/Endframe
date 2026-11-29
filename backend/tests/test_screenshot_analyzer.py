"""Tests for screenshot OCR, pHash similarity, persistence, and POST /api/analyze/screenshot."""

from __future__ import annotations

import io
import socket
import urllib.request
from pathlib import Path

import httpx
import pytesseract
import pytest
from fastapi.testclient import TestClient
from PIL import Image, ImageDraw
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.db.base import Base
from app.db.models import Brand, BrandAsset
from app.main import app
from app.services.scan_repository import get_scan_repository
from app.services.screenshot_analyzer import (
    MAX_SCREENSHOT_BYTES,
    ScreenshotValidationError,
    analyze_screenshot_bytes,
    validate_screenshot_bytes,
)

client = TestClient(app)


def _make_sample_image_bytes(fmt: str = "PNG", size: tuple[int, int] = (240, 120)) -> bytes:
    img = Image.new("RGB", size, color=(245, 248, 255))
    draw = ImageDraw.Draw(img)
    draw.rectangle([10, 10, 230, 50], fill=(15, 70, 160))
    draw.rectangle([20, 65, 180, 95], fill=(220, 225, 235))
    buf = io.BytesIO()
    img.save(buf, format=fmt)
    return buf.getvalue()


def test_screenshot_endpoint_png_jpeg_and_zero_network(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("GEMINI_API_KEY", "")
    monkeypatch.setattr(
        pytesseract,
        "image_to_string",
        lambda _img: (
            "PayPal Security Alert: Account suspended. "
            "Verify your password immediately at https://paypal-login-check.xyz/auth"
        ),
    )

    png_bytes = _make_sample_image_bytes("PNG")
    resp = client.post(
        "/api/analyze/screenshot",
        files={"file": ("capture.png", png_bytes, "image/png")},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["image_format"] == "png"
    assert body["ocr_status"] == "available"
    assert body["image_dimensions"] == {"width": 240, "height": 120}
    assert len(body["phash_hex"]) == 16
    assert body["extracted_urls"] == ["https://paypal-login-check.xyz/auth"]
    assert body["message_indicators"]["urgency_detected"] is True
    assert body["message_indicators"]["credential_request_detected"] is True
    assert "PayPal Security Alert" in (body["ocr_excerpt"] or "")

    report = body["report"]
    assert report["incident_id"].startswith("inc_")
    assert report["executive_summary"]
    assert report["risk_score"] >= 50
    assert report["suspected_brand"] == "PayPal"
    assert len(report["evidence"]) >= 3
    assert len({ev["source"] for ev in report["evidence"]}) >= 2
    assert report["external_reputation_status"] == "not_checked"

    # Valid JPEG screenshot
    jpg_bytes = _make_sample_image_bytes("JPEG")
    jpg_resp = client.post(
        "/api/analyze/screenshot",
        files={"file": ("capture.jpg", jpg_bytes, "image/jpeg")},
    )
    assert jpg_resp.status_code == 200
    assert jpg_resp.json()["image_format"] == "jpeg"

    # Verify analyze_screenshot_bytes directly with all socket/DNS/HTTP calls forbidden.
    def _forbid(*args: object, **kwargs: object) -> None:
        raise AssertionError("Screenshot analyzer must never fetch or open extracted URLs.")

    monkeypatch.setattr(socket, "socket", _forbid)
    monkeypatch.setattr(socket, "create_connection", _forbid)
    monkeypatch.setattr(socket, "getaddrinfo", _forbid)
    monkeypatch.setattr(urllib.request, "urlopen", _forbid)
    monkeypatch.setattr(httpx.Client, "request", _forbid)
    monkeypatch.setattr(httpx.AsyncClient, "request", _forbid)

    direct_res = analyze_screenshot_bytes(png_bytes)
    assert direct_res.report.suspected_brand == "PayPal"


def test_screenshot_multiple_urls_and_legitimate_content(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("GEMINI_API_KEY", "")
    monkeypatch.setattr(
        pytesseract,
        "image_to_string",
        lambda _img: (
            "Check https://example.com/help and https://example.com/help "
            "or https://portal-verify.xyz/login for details."
        ),
    )

    png_bytes = _make_sample_image_bytes("PNG")
    res = analyze_screenshot_bytes(png_bytes)
    # Deduplicated to 2 unique normalized URLs
    assert res.extracted_urls == [
        "https://example.com/help",
        "https://portal-verify.xyz/login",
    ]
    assert any("2 unique URLs" in lim for lim in res.report.limitations)

    # Legitimate plain screenshot without phishing language or URLs
    monkeypatch.setattr(
        pytesseract,
        "image_to_string",
        lambda _img: "Welcome to our company quarterly newsletter.",
    )
    benign = analyze_screenshot_bytes(png_bytes)
    assert benign.extracted_urls == []
    assert benign.report.threat_classification == "low_risk_or_benign"
    assert benign.report.risk_score < 30


def test_missing_tesseract_and_ocr_failure_and_empty_ocr(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("GEMINI_API_KEY", "")
    jpg_bytes = _make_sample_image_bytes("JPEG")

    # Missing Tesseract binary (and no RapidOCR fallback)
    def _missing_tesseract(_img: object) -> str:
        raise pytesseract.TesseractNotFoundError()

    monkeypatch.setattr(pytesseract, "image_to_string", _missing_tesseract)
    monkeypatch.setattr(
        "app.services.screenshot_analyzer._run_rapidocr_fallback",
        lambda _img: None,
    )
    resp = client.post(
        "/api/analyze/screenshot",
        files={"file": ("shot.jpg", jpg_bytes, "image/jpeg")},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["ocr_status"] == "unavailable"
    assert body["extracted_urls"] == []
    assert body["report"]["threat_classification"] == "inconclusive"
    assert any("Tesseract OCR" in lim for lim in body["report"]["limitations"])

    # TesseractError runtime failure
    def _ocr_error(_img: object) -> str:
        raise pytesseract.TesseractError(1, "OCR crashed")

    monkeypatch.setattr(pytesseract, "image_to_string", _ocr_error)
    err_res = analyze_screenshot_bytes(jpg_bytes)
    assert err_res.ocr_status == "unavailable"
    assert any("Tesseract OCR failed" in lim for lim in err_res.report.limitations)

    # Empty OCR text does not prove safety
    monkeypatch.setattr(pytesseract, "image_to_string", lambda _img: "   ")
    empty_ocr = analyze_screenshot_bytes(jpg_bytes)
    assert empty_ocr.ocr_status == "available"
    assert empty_ocr.ocr_excerpt is None
    assert any("does not prove the screenshot is safe" in lim for lim in empty_ocr.report.limitations)


def test_perceptual_hash_similarity_and_no_match(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("GEMINI_API_KEY", "")
    monkeypatch.setattr(
        pytesseract,
        "image_to_string",
        lambda _img: "Sign in to continue",
    )

    sample_bytes = _make_sample_image_bytes("PNG")
    ref_path = tmp_path / "sbi_login_ref.png"
    ref_path.write_bytes(sample_bytes)

    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)

    with Session(engine) as session:
        brand = Brand(name="SBI", display_name="State Bank of India", category="finance")
        session.add(brand)
        session.flush()
        session.add(
            BrandAsset(
                brand_id=brand.id,
                asset_type="login_screenshot",
                storage_path=str(ref_path),
            )
        )
        session.commit()

        res = analyze_screenshot_bytes(sample_bytes, session=session)
        assert res.report.suspected_brand == "SBI"
        assert res.phash_match is not None
        assert res.phash_match["matched"] is True
        assert res.phash_match["brand"] == "SBI"
        assert res.phash_match["distance"] == 0
        phash_items = [
            ev for ev in res.report.evidence if ev.category == "visual_phash_similarity"
        ]
        assert len(phash_items) == 1
        assert phash_items[0].source == "screenshot"
        assert phash_items[0].indicator_only is True
        assert "not a custom vision model" in phash_items[0].detail.lower()

    # No matching reference phash
    no_match_res = analyze_screenshot_bytes(
        sample_bytes,
        reference_phashes=[("PayPal", "0000000000000000")],
        phash_threshold=1,
    )
    assert no_match_res.phash_match is not None
    assert no_match_res.phash_match["matched"] is False
    assert no_match_res.phash_match["references_checked"] == 1


def test_screenshot_rejects_empty_corrupted_disguised_oversized_and_huge_dimensions() -> None:
    # Empty file
    empty_resp = client.post(
        "/api/analyze/screenshot",
        files={"file": ("empty.png", b"", "image/png")},
    )
    assert empty_resp.status_code == 422

    # Corrupted PNG
    corrupt_resp = client.post(
        "/api/analyze/screenshot",
        files={"file": ("corrupt.png", b"\x89PNG\r\n\x1a\ncorrupted-bytes", "image/png")},
    )
    assert corrupt_resp.status_code == 422

    # PDF disguised as PNG
    bad_file = client.post(
        "/api/analyze/screenshot",
        files={"file": ("fake.png", b"%PDF-1.7 disguised", "image/png")},
    )
    assert bad_file.status_code == 422

    # Unsupported GIF
    gif_resp = client.post(
        "/api/analyze/screenshot",
        files={"file": ("anim.gif", b"GIF89a\x01\x00\x01\x00", "image/gif")},
    )
    assert gif_resp.status_code == 422

    # Oversized > 5 MB
    oversized = b"\x89PNG\r\n\x1a\n" + (b"0" * (MAX_SCREENSHOT_BYTES + 10))
    too_big = client.post(
        "/api/analyze/screenshot",
        files={"file": ("big.png", oversized, "image/png")},
    )
    assert too_big.status_code == 413

    # Extremely large dimensions guard
    png_bytes = _make_sample_image_bytes("PNG", size=(240, 120))
    with pytest.raises(ScreenshotValidationError, match="exceed safe processing limits"):
        validate_screenshot_bytes(png_bytes, max_dimension=100)


def test_screenshot_persists_to_history_incident_and_pdf(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("GEMINI_API_KEY", "")
    get_scan_repository().reset_fallback()
    monkeypatch.setattr(
        pytesseract,
        "image_to_string",
        lambda _img: "Urgent: verify your SBI password at https://sbi-login-check.xyz/auth",
    )

    png_bytes = _make_sample_image_bytes("PNG")
    resp = client.post(
        "/api/analyze/screenshot",
        files={"file": ("login.png", png_bytes, "image/png")},
    )
    assert resp.status_code == 200
    incident_id = resp.json()["report"]["incident_id"]

    inc_resp = client.get(f"/api/incidents/{incident_id}")
    assert inc_resp.status_code == 200
    assert inc_resp.json()["incident_id"] == incident_id

    hist_resp = client.get("/api/history?limit=10")
    assert hist_resp.status_code == 200
    assert any(item["incident_id"] == incident_id for item in hist_resp.json()["items"])

    pdf_resp = client.get(f"/api/reports/{incident_id}/pdf")
    assert pdf_resp.status_code == 200
    assert pdf_resp.headers["content-type"] == "application/pdf"
    assert pdf_resp.content.startswith(b"%PDF-")
