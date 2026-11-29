"""Tests for QR code scanning service, persistence, and POST /api/analyze/qr endpoint."""

from __future__ import annotations

import io
import socket
import urllib.request

import httpx
import pytest
import qrcode
from fastapi.testclient import TestClient
from PIL import Image

from app.main import app
from app.services import qr_scanner as qr_service
from app.services.qr_scanner import MAX_QR_IMAGE_BYTES, analyze_qr_bytes
from app.services.scan_repository import get_scan_repository

client = TestClient(app)


def _make_qr_bytes(
    payload: str,
    fmt: str = "PNG",
    *,
    box_size: int = 8,
    border: int = 4,
) -> bytes:
    qr = qrcode.QRCode(box_size=box_size, border=border)
    qr.add_data(payload)
    qr.make(fit=True)
    img = qr.make_image(fill_color="black", back_color="white").convert("RGB")
    buf = io.BytesIO()
    img.save(buf, format=fmt)
    return buf.getvalue()


def _make_two_qr_png(payload1: str, payload2: str) -> bytes:
    qr1 = qrcode.QRCode(box_size=6, border=4)
    qr1.add_data(payload1)
    qr1.make(fit=True)
    img1 = qr1.make_image(fill_color="black", back_color="white").convert("RGB")

    qr2 = qrcode.QRCode(box_size=6, border=4)
    qr2.add_data(payload2)
    qr2.make(fit=True)
    img2 = qr2.make_image(fill_color="black", back_color="white").convert("RGB")

    gap = 40
    canvas = Image.new(
        "RGB",
        (img1.width + img2.width + gap, max(img1.height, img2.height)),
        color="white",
    )
    canvas.paste(img1, (0, 0))
    canvas.paste(img2, (img1.width + gap, 0))
    buf = io.BytesIO()
    canvas.save(buf, format="PNG")
    return buf.getvalue()


def test_analyze_qr_valid_url_png_and_jpeg_zero_network(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("GEMINI_API_KEY", "")

    png_bytes = _make_qr_bytes("https://sbi-login-check.xyz/kyc", fmt="PNG")
    resp = client.post(
        "/api/analyze/qr",
        files={"file": ("qr.png", png_bytes, "image/png")},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["image_format"] == "png"
    assert body["payload_type"] == "url"
    assert body["payload_category"] == "http_url"
    assert body["decoded_payload"] == "https://sbi-login-check.xyz/kyc"

    report = body["report"]
    assert report["incident_id"].startswith("inc_")
    assert report["executive_summary"]
    assert report["risk_score"] >= 50
    assert report["severity"] in {"medium", "high", "critical"}
    assert 0.0 <= report["confidence_score"] <= 1.0
    assert report["confidence_level"] in {"low", "medium", "high"}
    assert report["evidence_quality"] in {"low", "medium", "high"}
    assert report["threat_classification"] in {"suspicious", "likely_phishing"}
    assert report["suspected_brand"] == "SBI"
    assert len(report["evidence"]) >= 2
    assert any(ev["source"] == "qr" for ev in report["evidence"])
    assert len(report["attack_graph"]["nodes"]) >= 3
    assert report["attacker_intent"]["label"] == "hypothesis_not_proof"
    assert report["explanation"]["generation_mode"] == "rule_fallback"
    assert report["external_reputation_status"] == "not_checked"
    assert len(report["recommended_actions"]) >= 1
    assert len(report["limitations"]) >= 1

    # Legitimate URL in JPEG
    jpg_bytes = _make_qr_bytes("https://example.com/about", fmt="JPEG")
    jpg_resp = client.post(
        "/api/analyze/qr",
        files={"file": ("qr.jpg", jpg_bytes, "image/jpeg")},
    )
    assert jpg_resp.status_code == 200
    jpg_body = jpg_resp.json()
    assert jpg_body["image_format"] == "jpeg"
    assert jpg_body["payload_type"] == "url"
    assert jpg_body["payload_category"] == "http_url"
    assert jpg_body["report"]["suspected_brand"] is None
    assert jpg_body["report"]["risk_score"] < 50

    # Verify analyze_qr_bytes directly with all socket/DNS/HTTP calls forbidden.
    def _forbid(*args: object, **kwargs: object) -> None:
        raise AssertionError("QR analyzer must never fetch or open decoded URLs.")

    monkeypatch.setattr(socket, "socket", _forbid)
    monkeypatch.setattr(socket, "create_connection", _forbid)
    monkeypatch.setattr(socket, "getaddrinfo", _forbid)
    monkeypatch.setattr(urllib.request, "urlopen", _forbid)
    monkeypatch.setattr(httpx.Client, "request", _forbid)
    monkeypatch.setattr(httpx.AsyncClient, "request", _forbid)

    direct_res = analyze_qr_bytes(png_bytes)
    assert direct_res.payload_type == "url"
    assert direct_res.report.suspected_brand == "SBI"


def test_analyze_qr_suspicious_non_brand_url(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GEMINI_API_KEY", "")
    png_bytes = _make_qr_bytes("http://192.168.1.50/login/verify-account", fmt="PNG")
    resp = client.post(
        "/api/analyze/qr",
        files={"file": ("suspicious.png", png_bytes, "image/png")},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["payload_type"] == "url"
    assert body["report"]["risk_score"] >= 30
    assert body["report"]["threat_classification"] in {"suspicious", "likely_phishing"}


def test_analyze_qr_non_url_payload(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GEMINI_API_KEY", "")
    wifi_secret = "SuperSecretWifiPass99"
    png_bytes = _make_qr_bytes(f"WIFI:S:OfficeGuest;T:WPA;P:{wifi_secret};;", fmt="PNG")
    resp = client.post(
        "/api/analyze/qr",
        files={"file": ("wifi.png", png_bytes, "image/png")},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["payload_type"] == "text"
    assert body["payload_category"] == "wifi_config"
    assert body["decoded_payload"].startswith("WIFI:")
    assert body["report"]["threat_classification"] == "non_url_qr_payload"
    # WiFi password must never be leaked into evidence or explanation text
    evidence_blob = " ".join(ev["detail"] for ev in body["report"]["evidence"])
    assert wifi_secret not in evidence_blob
    assert wifi_secret not in body["report"]["explanation"]["narrative"]


def test_analyze_qr_plain_text_upi_and_schemes(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GEMINI_API_KEY", "")

    # Plain text
    text_resp = client.post(
        "/api/analyze/qr",
        files={"file": ("text.png", _make_qr_bytes("Conference Badge #402"), "image/png")},
    )
    assert text_resp.status_code == 200
    assert text_resp.json()["payload_category"] == "plain_text"
    assert text_resp.json()["report"]["threat_classification"] == "non_url_qr_payload"

    # UPI payment URI
    upi_resp = client.post(
        "/api/analyze/qr",
        files={
            "file": (
                "upi.png",
                _make_qr_bytes("upi://pay?pa=merchant@upi&pn=DemoStore&am=100"),
                "image/png",
            )
        },
    )
    assert upi_resp.status_code == 200
    assert upi_resp.json()["payload_category"] == "upi_payment"
    assert upi_resp.json()["report"]["threat_classification"] == "non_url_qr_payload"

    # Dangerous URI scheme (javascript:)
    js_resp = client.post(
        "/api/analyze/qr",
        files={"file": ("js.png", _make_qr_bytes("javascript:alert(1)"), "image/png")},
    )
    assert js_resp.status_code == 200
    js_body = js_resp.json()
    assert js_body["payload_type"] == "text"
    assert js_body["payload_category"] == "dangerous_uri"
    assert js_body["report"]["risk_score"] >= 50
    assert js_body["report"]["threat_classification"] in {"suspicious", "likely_phishing"}

    # Other unsupported URI scheme
    other_resp = client.post(
        "/api/analyze/qr",
        files={"file": ("other.png", _make_qr_bytes("customapp://open/item/42"), "image/png")},
    )
    assert other_resp.status_code == 200
    assert other_resp.json()["payload_category"] == "other_uri"


def test_analyze_qr_rejects_invalid_empty_corrupted_and_unsupported_files() -> None:
    # Empty file
    empty_resp = client.post(
        "/api/analyze/qr",
        files={"file": ("empty.png", b"", "image/png")},
    )
    assert empty_resp.status_code == 422

    # Corrupted PNG (valid magic bytes, invalid pixel payload)
    corrupt_resp = client.post(
        "/api/analyze/qr",
        files={"file": ("corrupt.png", b"\x89PNG\r\n\x1a\nnot-valid-png-data", "image/png")},
    )
    assert corrupt_resp.status_code == 422

    # PDF bytes disguised with .png filename must be rejected by magic-byte check
    fake_png = client.post(
        "/api/analyze/qr",
        files={"file": ("evil.png", b"%PDF-1.7 not a png", "image/png")},
    )
    assert fake_png.status_code == 422

    # Unsupported GIF format
    gif_resp = client.post(
        "/api/analyze/qr",
        files={"file": ("anim.gif", b"GIF89a\x01\x00\x01\x00", "image/gif")},
    )
    assert gif_resp.status_code == 422

    # Valid blank PNG with no QR code
    blank_buf = io.BytesIO()
    Image.new("RGB", (120, 120), color="white").save(blank_buf, format="PNG")
    no_qr = client.post(
        "/api/analyze/qr",
        files={"file": ("blank.png", blank_buf.getvalue(), "image/png")},
    )
    assert no_qr.status_code == 422


def test_analyze_qr_rejects_oversized_file() -> None:
    oversized = b"\x89PNG\r\n\x1a\n" + (b"0" * (MAX_QR_IMAGE_BYTES + 10))
    resp = client.post(
        "/api/analyze/qr",
        files={"file": ("huge.png", oversized, "image/png")},
    )
    assert resp.status_code == 413


def test_analyze_qr_difficult_quality_and_multiple_qr_codes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("GEMINI_API_KEY", "")

    # Difficult-to-read QR: zero quiet-zone border & small box_size
    tight_qr = _make_qr_bytes("https://example.org/verify", fmt="PNG", box_size=2, border=0)
    tight_resp = client.post(
        "/api/analyze/qr",
        files={"file": ("tight.png", tight_qr, "image/png")},
    )
    assert tight_resp.status_code == 200
    assert tight_resp.json()["decoded_payload"] == "https://example.org/verify"

    # Multiple QR codes in one image must not be silently ignored
    multi_png = _make_two_qr_png("https://example.com/one", "https://example.com/two")
    multi_resp = client.post(
        "/api/analyze/qr",
        files={"file": ("multi.png", multi_png, "image/png")},
    )
    assert multi_resp.status_code == 422
    assert "multiple qr" in multi_resp.json()["detail"].lower()


def test_analyze_qr_url_analyzer_failure_and_gemini_unavailable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("GEMINI_API_KEY", "fake-key-that-will-fail")
    monkeypatch.setattr(
        httpx,
        "post",
        lambda *args, **kwargs: (_ for _ in ()).throw(httpx.ConnectError("offline")),
    )

    def _boom(_url: str) -> object:
        raise RuntimeError("Simulated URL analyzer crash")

    monkeypatch.setattr(qr_service, "analyze_url", _boom)

    png_bytes = _make_qr_bytes("https://example.com/login", fmt="PNG")
    resp = client.post(
        "/api/analyze/qr",
        files={"file": ("qr.png", png_bytes, "image/png")},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["report"]["threat_classification"] == "inconclusive"
    assert any("internal error" in lim.lower() for lim in body["report"]["limitations"])
    assert body["report"]["explanation"]["generation_mode"] == "rule_fallback"


def test_qr_scan_persists_to_history_incident_and_pdf(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("GEMINI_API_KEY", "")
    get_scan_repository().reset_fallback()

    png_bytes = _make_qr_bytes("https://sbi-login-check.xyz/kyc", fmt="PNG")
    scan_resp = client.post(
        "/api/analyze/qr",
        files={"file": ("qr.png", png_bytes, "image/png")},
    )
    assert scan_resp.status_code == 200
    incident_id = scan_resp.json()["report"]["incident_id"]

    # Retrieve incident
    inc_resp = client.get(f"/api/incidents/{incident_id}")
    assert inc_resp.status_code == 200
    assert inc_resp.json()["incident_id"] == incident_id

    # Verify history & dashboard summary
    hist_resp = client.get("/api/history?limit=10")
    assert hist_resp.status_code == 200
    assert any(item["incident_id"] == incident_id for item in hist_resp.json()["items"])

    dash_resp = client.get("/api/dashboard/summary")
    assert dash_resp.status_code == 200
    assert dash_resp.json()["total_scans"] >= 1

    # Verify PDF export
    pdf_resp = client.get(f"/api/reports/{incident_id}/pdf")
    assert pdf_resp.status_code == 200
    assert pdf_resp.headers["content-type"] == "application/pdf"
    assert pdf_resp.content.startswith(b"%PDF-")
