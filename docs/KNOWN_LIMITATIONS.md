# PhishGuard AI — Known Limitations

1. **Static Inspection Boundary**: URL, QR, and Screenshot scanners perform static analysis without visiting or rendering live target pages; `/api/analyze/qr` and `/api/analyze/screenshot` report `external_reputation_status: "not_checked"`. Use **Full Investigation** (`/api/investigate`) for passive OSINT checks (RDAP, DNS, crt.sh, URLhaus, optional VirusTotal/OpenPhish).
2. **External Provider Availability**:
   - Without `GEMINI_API_KEY` (or when Gemini quota/network fails), explanations use the deterministic plain-language `rule_fallback` template.
   - Without `VT_API_KEY`, VirusTotal enrichment reports `unavailable` in `osint_findings`.
3. **OCR Engine Dependency**: Screenshot OCR prefers `tesseract` on `PATH` and falls back automatically to local `rapidocr-onnxruntime` when `tesseract` is missing. Very low-resolution or heavily stylized text may still yield partial or empty OCR output.
4. **Perceptual Hashing (`pHash`)**: Visual brand matching requires local curated `brand_assets` images in the database and is strictly a supporting indicator, not a deep-learning vision model.
5. **QR Multi-Code Images**: Images containing multiple QR codes are rejected with HTTP `422` rather than returning multiple reports.
6. **Chrome Extension Image Fetch**: Authenticated (`401`/`403`), expired (`404`/`410`), or non-PNG/JPEG (e.g., SVG/WebP) web images cannot be scanned via `/api/analyze/screenshot`.
7. **Persistence Fallback**: When MySQL 8.4 is not running, `ScanRepository` falls back to an in-memory SQLite database (data resets when the backend restarts).
