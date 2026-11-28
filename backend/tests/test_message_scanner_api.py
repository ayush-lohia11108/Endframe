"""Tests for baseline training/evaluation, link inspection, risk engine, and message API."""

from __future__ import annotations

import socket
import urllib.request
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.services.message_analyzer import analyze_message, reset_model_cache
from app.services.message_scanner import MAX_TXT_UPLOAD_BYTES, scan_message
from app.services.risk_engine import assess_message_risk
from models.evaluate_model import evaluate_held_out_split
from models.train_model import train_and_save

client = TestClient(app)


@pytest.fixture(autouse=True)
def _no_network_and_reset_cache(monkeypatch: pytest.MonkeyPatch) -> None:
    reset_model_cache()

    def _forbid(*args: object, **kwargs: object) -> None:
        raise AssertionError("Network/DNS access is forbidden during offline message scanning.")

    monkeypatch.setattr(socket, "create_connection", _forbid)
    monkeypatch.setattr(socket, "getaddrinfo", _forbid)
    monkeypatch.setattr(urllib.request, "urlopen", _forbid)


def test_default_trained_model_artifact_loads_and_predicts() -> None:
    res = analyze_message(
        "URGENT: Verify your password immediately at https://auth-check.example/login"
    )
    assert res["model_prediction"] == "phishing"
    assert 0.5 <= res["model_confidence"] <= 1.0
    assert res["model_version"] == "tfidf-logreg-v1"


def test_train_and_evaluate_pipeline_in_tmp_dir(tmp_path: Path) -> None:
    model_path = tmp_path / "model.joblib"
    eval_path = tmp_path / "eval.joblib"
    report_path = tmp_path / "report.md"

    train_info = train_and_save(
        model_output_path=model_path,
        eval_output_path=eval_path,
    )
    assert model_path.is_file()
    assert eval_path.is_file()
    assert train_info["train_count"] > 0 and train_info["test_count"] > 0

    metrics = evaluate_held_out_split(
        eval_artifact_path=eval_path,
        report_path=report_path,
    )
    assert report_path.is_file()
    assert 0.0 <= metrics["precision"] <= 1.0
    assert 0.0 <= metrics["recall"] <= 1.0
    assert 0.0 <= metrics["f1_score"] <= 1.0
    assert 0.0 <= metrics["false_positive_rate"] <= 1.0
    assert metrics["confusion_matrix"]["tp"] + metrics["confusion_matrix"]["fn"] == metrics["test_distribution"]["phishing"]


def test_risk_engine_bounds_ml_signal_alone() -> None:
    # Even 100% ML confidence alone without rule or URL signals stays Low Risk.
    ml_only = assess_message_risk(
        model_prediction="phishing",
        model_confidence=1.0,
        features={
            "urgency_detected": False,
            "credential_request_detected": False,
            "financial_request_detected": False,
            "suspicious_phrases": [],
            "embedded_urls": [],
        },
    )
    assert ml_only.risk_score == 20.0
    assert ml_only.risk_level == "Low Risk"
    assert ml_only.classification == "low_suspicion"


def test_scan_message_inspects_embedded_urls_and_merges_evidence(monkeypatch: pytest.MonkeyPatch) -> None:
    def _forbid(*args: object, **kwargs: object) -> None:
        raise AssertionError("Socket/HTTP access is forbidden during offline message scanning.")

    monkeypatch.setattr(socket, "socket", _forbid)
    monkeypatch.setattr(httpx.Client, "request", _forbid)
    monkeypatch.setattr(httpx.AsyncClient, "request", _forbid)

    msg = (
        "Urgent: verify your password immediately at "
        "http://192.0.2.44/login or https://xn--80ak6aa92e.xyz/auth"
    )
    result = scan_message(msg)
    assert result.scan_type == "message"
    assert len(result.inspected_urls) == 2
    assert all(item.valid for item in result.inspected_urls)

    evidence_types = {ev.type for ev in result.evidence}
    assert "urgency_language" in evidence_types
    assert "credential_request" in evidence_types
    assert "embedded_urls" in evidence_types
    assert "ip_hostname" in evidence_types
    assert "idn_punycode" in evidence_types
    assert "suspicious_tld" in evidence_types
    assert result.risk_score >= 60.0
    assert result.risk_level in {"High Risk", "Critical"}
    assert result.classification == "likely_phishing"


def test_api_analyze_message_json_phishing_and_legitimate() -> None:
    # The route returns MessageScanResponse (flat, frontend-compatible shape).
    phish_resp = client.post(
        "/api/analyze/message",
        json={
            "text": (
                "URGENT: Your mailbox will be disabled today. Confirm your password "
                "immediately at https://mailbox-security-check.xyz/restore."
            )
        },
    )
    assert phish_resp.status_code == 200
    body = phish_resp.json()
    # -- required MessageScanResponse fields --
    assert body["scan_type"] == "message"
    assert isinstance(body["scanned_input"], str) and len(body["scanned_input"]) > 0
    assert body["risk_score"] >= 60
    assert body["risk_level"] in {"High Risk", "Critical"}
    # classification is a free-form narrative string from the fallback / Gemini
    assert isinstance(body["classification"], str) and len(body["classification"]) > 0
    # evidence is a list of pre-formatted strings ("[HIGH] Title: desc")
    assert isinstance(body["evidence"], list) and len(body["evidence"]) > 0
    # build_scan_payload uses analyze_message evidence (urgency/credential/etc.),
    # not URL-analyzer evidence; TLD signals are covered by the scan_message test.
    assert any(
        any(kw in e.lower() for kw in ("urgent", "credential", "password", "verify", "phishing", "suspicious"))
        for e in body["evidence"]
    )
    assert isinstance(body["attack_strategy"], str)
    assert isinstance(body["recommendations"], list) and len(body["recommendations"]) > 0
    assert isinstance(body["limitations"], str)

    legit_resp = client.post(
        "/api/analyze/message",
        json={
            "text": (
                "Hi team, the project review is scheduled for 2:00 PM tomorrow in the "
                "main meeting room. Please bring the latest status update."
            )
        },
    )
    assert legit_resp.status_code == 200
    legit_body = legit_resp.json()
    assert legit_body["risk_score"] < 20
    assert legit_body["risk_level"] in {"Safe", "Low Risk"}
    assert isinstance(legit_body["scan_type"], str)


def test_api_analyze_message_txt_upload_success_and_validation() -> None:
    # The route returns MessageScanResponse (flat shape) — no input_source / filename / features.
    txt_bytes = (
        b"We detected unusual activity on your bank profile. "
        b"Reply with your one-time password immediately."
    )
    ok_resp = client.post(
        "/api/analyze/message",
        files={"file": ("suspicious.txt", txt_bytes, "text/plain")},
    )
    assert ok_resp.status_code == 200
    body = ok_resp.json()
    # Flat MessageScanResponse fields
    assert body["scan_type"] == "message"
    assert isinstance(body["scanned_input"], str) and "password" in body["scanned_input"].lower()
    assert body["risk_score"] >= 35
    assert body["risk_level"] in {"Medium Risk", "High Risk", "Critical"}
    assert isinstance(body["evidence"], list) and len(body["evidence"]) > 0
    # Credential-request evidence should appear as a formatted string
    assert any("credential" in e.lower() or "password" in e.lower() for e in body["evidence"])

    # Reject .eml extension
    eml_resp = client.post(
        "/api/analyze/message",
        files={"file": ("email.eml", b"Subject: Hello\n\nBody", "message/rfc822")},
    )
    assert eml_resp.status_code == 422

    # Reject PDF disguised as .txt
    pdf_resp = client.post(
        "/api/analyze/message",
        files={"file": ("fake.txt", b"%PDF-1.7\n...", "text/plain")},
    )
    assert pdf_resp.status_code == 422

    # Reject > 1 MB upload
    oversized = b"a" * (MAX_TXT_UPLOAD_BYTES + 1)
    big_resp = client.post(
        "/api/analyze/message",
        files={"file": ("large.txt", oversized, "text/plain")},
    )
    assert big_resp.status_code == 422

    # Reject empty whitespace JSON text
    empty_resp = client.post("/api/analyze/message", json={"text": "   "})
    assert empty_resp.status_code == 422


def test_openapi_registers_analyze_message_route() -> None:
    resp = client.get("/openapi.json")
    assert resp.status_code == 200
    paths = resp.json()["paths"]
    assert "/api/analyze/message" in paths and "post" in paths["/api/analyze/message"]
