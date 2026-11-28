"""Pydantic request and response schemas for static URL and message analysis."""

from typing import Literal
from pydantic import BaseModel, Field, field_validator

MAX_URL_LENGTH = 2048
MAX_MESSAGE_LENGTH = 1024 * 1024  # 1 MB character/byte ceiling aligned with .txt upload cap


class UrlAnalyzeRequest(BaseModel):
    """Request payload for static URL analysis."""

    url: str = Field(
        ...,
        description="HTTP or HTTPS URL to analyze statically.",
        examples=["https://example.com/login"],
    )

    @field_validator("url")
    @classmethod
    def validate_non_empty_and_length(cls, value: str) -> str:
        """Ensure submitted URL is non-empty and within the maximum length."""
        if len(value) > MAX_URL_LENGTH:
            raise ValueError(
                f"URL exceeds maximum allowed length of {MAX_URL_LENGTH} characters."
            )
        stripped = value.strip()
        if not stripped:
            raise ValueError("URL must not be empty.")
        return stripped


class EvidenceItem(BaseModel):
    """Individual explainable signal observed during static analysis."""

    id: str = Field(..., description="Unique identifier for this evidence item.")
    type: str = Field(..., description="Machine-readable signal category.")
    title: str = Field(..., description="Short human-readable finding title.")
    description: str = Field(
        ..., description="Detailed, non-conclusive explanation of the signal."
    )
    severity: Literal["info", "low", "medium", "high"] = Field(
        ..., description="Signal severity level prior to aggregate risk scoring."
    )
    source: str = Field(..., description="Analyzer module that produced this signal.")


class UrlFeatures(BaseModel):
    """Lexical, structural, and encoding features extracted from a URL."""

    scheme: Literal["http", "https"]
    explicit_scheme: bool
    port: int | None = None
    url_length: int
    hostname_length: int
    path_length: int
    query_length: int
    has_query: bool
    has_fragment: bool
    dot_count: int
    hyphen_count: int
    digit_count: int
    label_count: int
    subdomain_count: int
    subdomains: list[str]
    domain_label: str | None = None
    registered_domain: str | None = None
    tld: str | None = None
    effective_tld: str | None = None
    is_ip: bool
    ip_version: Literal[4, 6] | None = None
    is_idn: bool
    has_punycode: bool
    ascii_hostname: str
    unicode_hostname: str
    has_suspicious_tld: bool
    url_entropy: float
    hostname_entropy: float
    path_entropy: float


class UrlAnalysisResponse(BaseModel):
    """Response payload for static URL analysis."""

    scan_id: str
    scan_type: Literal["url"] = "url"
    normalized_url: str
    hostname: str
    features: UrlFeatures
    risk_score: float | None = Field(
        default=None,
        description="Reserved for future risk engine; always null in this milestone.",
    )
    risk_level: Literal["inconclusive"] = "inconclusive"
    classification: Literal["inconclusive"] = "inconclusive"
    evidence: list[EvidenceItem]
    recommendations: list[str]
    limitations: list[str]


class MessageAnalyzeRequest(BaseModel):
    """Request payload for pasted message text analysis."""

    text: str = Field(
        ...,
        description="Message text content to analyze offline.",
        examples=["URGENT: Verify your password immediately at https://example.com/login"],
    )

    @field_validator("text")
    @classmethod
    def validate_non_empty_and_length(cls, value: str) -> str:
        """Ensure submitted message text is non-empty and within the maximum length."""
        if len(value) > MAX_MESSAGE_LENGTH:
            raise ValueError(
                f"Message exceeds maximum allowed length of {MAX_MESSAGE_LENGTH} characters."
            )
        stripped = value.strip()
        if not stripped:
            raise ValueError("Message text must not be empty.")
        return stripped


class MessageFeaturesSchema(BaseModel):
    """Rule-based linguistic and structural features extracted from a message."""

    urgency_detected: bool
    credential_request_detected: bool
    financial_request_detected: bool
    suspicious_phrases: list[str]
    embedded_urls: list[str]


class InspectedUrlSummary(BaseModel):
    """Static URL inspection outcome for a URL extracted from a message."""

    raw_url: str
    normalized_url: str | None = None
    hostname: str | None = None
    valid: bool
    features: UrlFeatures | None = None
    evidence: list[EvidenceItem] = Field(default_factory=list)
    error: str | None = None


class MessageAnalysisResponse(BaseModel):
    """Response payload for integrated message, embedded-URL, and risk analysis."""

    scan_id: str
    scan_type: Literal["message"] = "message"
    input_source: Literal["text", "txt_upload"]
    filename: str | None = None
    text_length: int
    model_prediction: Literal["phishing", "legitimate"]
    model_confidence: float = Field(..., ge=0.0, le=1.0)
    model_version: str
    features: MessageFeaturesSchema
    inspected_urls: list[InspectedUrlSummary]
    risk_score: float = Field(..., ge=0.0, le=100.0)
    risk_level: Literal["Safe", "Low Risk", "Medium Risk", "High Risk", "Critical"]
    classification: Literal[
        "likely_benign",
        "low_suspicion",
        "suspicious",
        "likely_phishing",
    ]
    score_breakdown: dict[str, float]
    evidence: list[EvidenceItem]
    recommendations: list[str]
    limitations: list[str]


class MessageScanResponse(BaseModel):
    """Frontend-compatible flat response from POST /api/analyze/message.

    Matches the RawScanResponse interface consumed by src/services/mappers.ts
    so the existing mapRawToScanReport() adapter works without change.
    """

    scan_type: Literal["message"] = "message"
    scanned_input: str
    risk_score: int = Field(..., ge=0, le=100)
    risk_level: Literal["Safe", "Low Risk", "Medium Risk", "High Risk", "Critical"]
    classification: str
    evidence: list[str]
    attack_strategy: str
    recommendations: list[str]
    limitations: str

