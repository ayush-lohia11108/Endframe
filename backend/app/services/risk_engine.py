"""Deterministic, explainable risk assessment engine for PhishGuard AI."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Literal

RiskLevel = Literal["Safe", "Low Risk", "Medium Risk", "High Risk", "Critical"]
Classification = Literal[
    "likely_benign",
    "low_suspicion",
    "suspicious",
    "likely_phishing",
]

# Deterministic point weights for message and embedded-URL indicators.
MESSAGE_RULE_WEIGHTS: dict[str, float] = {
    "credential_request": 30.0,
    "urgency_language": 20.0,
    "financial_request": 20.0,
    "suspicious_phrases_single": 15.0,
    "suspicious_phrases_multiple": 20.0,
    "embedded_urls_present": 5.0,
}

EMBEDDED_URL_SIGNAL_WEIGHTS: dict[str, float] = {
    "ip_hostname": 20.0,
    "idn_punycode": 20.0,
    "suspicious_tld": 10.0,
    "high_entropy": 10.0,
    "excessive_subdomains": 10.0,
    "unencrypted_scheme": 5.0,
    "malformed_embedded_url": 5.0,
}

MAX_ML_SUPPORT_WEIGHT = 20.0


@dataclass(frozen=True)
class RiskAssessment:
    """Deterministic risk score, severity label, classification, and breakdown."""

    risk_score: float
    risk_level: RiskLevel
    classification: Classification
    score_breakdown: dict[str, float]


def _classify_score(score: float) -> tuple[RiskLevel, Classification]:
    """Map numeric risk score (0-100) to human-readable level and classification."""
    if score < 15.0:
        return "Safe", "likely_benign"
    if score < 35.0:
        return "Low Risk", "low_suspicion"
    if score < 60.0:
        return "Medium Risk", "suspicious"
    if score < 80.0:
        return "High Risk", "likely_phishing"
    return "Critical", "likely_phishing"


def assess_message_risk(
    *,
    model_prediction: Literal["phishing", "legitimate"],
    model_confidence: float,
    features: dict[str, Any],
    url_signal_types: set[str] | list[str] = (),
    malformed_url_count: int = 0,
) -> RiskAssessment:
    """Compute a deterministic risk assessment from rule, URL, and ML signals.

    ML predictions act strictly as bounded supporting signals (max +20 points)
    and never independently dictate a High Risk or Critical verdict.
    """
    breakdown: dict[str, float] = {}

    if features.get("credential_request_detected"):
        breakdown["credential_request"] = MESSAGE_RULE_WEIGHTS["credential_request"]
    if features.get("urgency_detected"):
        breakdown["urgency_language"] = MESSAGE_RULE_WEIGHTS["urgency_language"]
    if features.get("financial_request_detected"):
        breakdown["financial_request"] = MESSAGE_RULE_WEIGHTS["financial_request"]

    suspicious_phrases = features.get("suspicious_phrases") or []
    if len(suspicious_phrases) >= 2:
        breakdown["suspicious_phrases"] = MESSAGE_RULE_WEIGHTS["suspicious_phrases_multiple"]
    elif len(suspicious_phrases) == 1:
        breakdown["suspicious_phrases"] = MESSAGE_RULE_WEIGHTS["suspicious_phrases_single"]

    embedded_urls = features.get("embedded_urls") or []
    if embedded_urls:
        breakdown["embedded_urls_present"] = MESSAGE_RULE_WEIGHTS["embedded_urls_present"]

    # Score distinct embedded URL signal categories once to avoid linear inflation.
    for signal_type in sorted(set(url_signal_types)):
        weight = EMBEDDED_URL_SIGNAL_WEIGHTS.get(signal_type)
        if weight:
            breakdown[f"url:{signal_type}"] = weight

    if malformed_url_count > 0:
        breakdown["url:malformed_embedded_url"] = EMBEDDED_URL_SIGNAL_WEIGHTS["malformed_embedded_url"]

    clamped_conf = max(0.0, min(1.0, float(model_confidence)))
    if model_prediction == "phishing":
        ml_points = round(MAX_ML_SUPPORT_WEIGHT * clamped_conf, 2)
        if ml_points > 0.0:
            breakdown["ml_supporting_signal"] = ml_points

    raw_total = sum(breakdown.values())
    risk_score = round(min(100.0, max(0.0, raw_total)), 2)
    risk_level, classification = _classify_score(risk_score)

    return RiskAssessment(
        risk_score=risk_score,
        risk_level=risk_level,
        classification=classification,
        score_breakdown=breakdown,
    )
