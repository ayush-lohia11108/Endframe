"""Pydantic request and response schemas for static URL analysis."""

from typing import Literal

from pydantic import BaseModel, Field, field_validator

MAX_URL_LENGTH = 2048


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
