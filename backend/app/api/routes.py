"""API route definitions for PhishGuard AI."""

from fastapi import APIRouter, HTTPException, Request
from fastapi.encoders import jsonable_encoder
from pydantic import ValidationError
from starlette.datastructures import UploadFile

from app.schemas.analysis import (
    MessageAnalyzeRequest,
    MessageScanResponse,
    UrlAnalysisResponse,
    UrlAnalyzeRequest,
)
from app.services.export_message_scan_result import build_scan_payload
from app.services.message_scanner import (
    MessageValidationError,
    validate_txt_upload,
)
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


def _validation_http_error(loc: list[str], msg: str) -> HTTPException:
    return HTTPException(
        status_code=422,
        detail=[{"type": "value_error", "loc": loc, "msg": msg}],
    )


@router.post(
    "/analyze/message",
    response_model=MessageScanResponse,
    summary="Analyze pasted message text or a .txt upload",
    description=(
        "Accepts either JSON (`{\"text\": \"...\"}`) or multipart/form-data with a "
        "plain-text `.txt` upload (<= 1 MB) or `text` field. Runs offline TF-IDF + "
        "Logistic Regression inference, extracts rule-based indicators, inspects "
        "embedded URLs statically, generates a Gemini narrative (with deterministic "
        "fallback), and returns a frontend-compatible risk assessment."
    ),
)
async def analyze_message_endpoint(request: Request) -> MessageScanResponse:
    """Validate and analyze submitted message text or a .txt upload."""
    content_type = request.headers.get("content-type", "").lower()

    try:
        if "multipart/form-data" in content_type or "application/x-www-form-urlencoded" in content_type:
            form = await request.form()
            uploaded_file = form.get("file")
            form_text = form.get("text")

            if isinstance(uploaded_file, UploadFile):
                raw_bytes = await uploaded_file.read()
                raw_text = validate_txt_upload(
                    filename=uploaded_file.filename,
                    content=raw_bytes,
                    content_type=uploaded_file.content_type,
                )
            elif isinstance(form_text, str):
                validated = MessageAnalyzeRequest(text=form_text)
                raw_text = validated.text
            else:
                raise _validation_http_error(
                    ["body"],
                    "Provide either a 'file' (.txt upload) or 'text' form field.",
                )
        else:
            try:
                raw_body = await request.json()
            except Exception as exc:
                raise _validation_http_error(["body"], "Invalid JSON request body.") from exc

            if not isinstance(raw_body, dict):
                raise _validation_http_error(["body"], "JSON payload must be an object with a 'text' field.")

            validated = MessageAnalyzeRequest.model_validate(raw_body)
            raw_text = validated.text

        payload = build_scan_payload(raw_text)
        return MessageScanResponse(**payload)

    except ValidationError as exc:
        raise HTTPException(status_code=422, detail=jsonable_encoder(exc.errors())) from exc
    except MessageValidationError as exc:
        raise _validation_http_error(["body", "text"], str(exc)) from exc

