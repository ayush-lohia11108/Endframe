"""API route definitions for PhishGuard AI."""

from fastapi import APIRouter, HTTPException

from app.schemas.analysis import UrlAnalysisResponse, UrlAnalyzeRequest
from app.services.url_analyzer import UrlValidationError, analyze_url

router = APIRouter(prefix="/api", tags=["Analysis"])


@router.post(
    "/analyze/url",
    response_model=UrlAnalysisResponse,
    summary="Analyze a URL statically",
    description=(
        "Performs purely offline lexical, structural, and heuristic analysis on an "
        "HTTP or HTTPS URL without making outbound network requests. Returns "
        "inconclusive risk metadata for this milestone."
    ),
)
async def analyze_url_endpoint(payload: UrlAnalyzeRequest) -> UrlAnalysisResponse:
    """Validate and statically analyze a submitted HTTP/HTTPS URL."""
    try:
        return analyze_url(payload.url)
    except UrlValidationError as exc:
        raise HTTPException(
            status_code=422,
            detail=[
                {
                    "type": "value_error",
                    "loc": ["body", "url"],
                    "msg": str(exc),
                    "input": payload.url,
                }
            ],
        ) from exc
