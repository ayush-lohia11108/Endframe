# PhishGuard AI — Security & Privacy Audit Report

**Branch:** `feat/threat-intelligence`  
**Audit Date:** 2026-11-29  

---

## Controls Verified

1. **Secrets & Environment Management**
   - `.gitignore` excludes `.env` and `.env.*`; `git ls-files` confirms no `.env` or API keys are tracked in Git.
   - Gemini and VirusTotal keys are read from environment variables only and never returned in API responses or logs.

2. **Safe Static Inspection (No SSRF / Auto-Execution)**
   - **URL Analyzer, QR Scanner, and Screenshot Scanner** never open, fetch, redirect-follow, or execute decoded/extracted URLs (verified with `socket`, `urllib.request`, and `httpx` monkeypatches in `test_url.py`, `test_qr_scanner.py`, and `test_screenshot_analyzer.py`).
   - Dangerous QR URI schemes (`javascript:`, `data:`, `file:`, `vbscript:`) are flagged as `dangerous_uri` and never passed to `analyze_url`.

3. **File Upload & Decompression Safety**
   - Both `/api/analyze/qr` and `/api/analyze/screenshot` enforce a **5 MB** limit (`413` on overshoot), verify **PNG/JPEG magic bytes** (`422` on spoofed PDFs/HTML/SVG/empty/corrupted payloads), and `screenshot_analyzer.py` enforces `MAX_SCREENSHOT_DIMENSION = 10_000` and `MAX_SCREENSHOT_PIXELS = 25_000_000` (`DecompressionBombWarning` / `DecompressionBombError` caught as `422`).
   - Extension `image_scanner.js` streams remote images with a 5 MB abort cap and 15s timeout before uploading bytes to `/api/analyze/screenshot`.

4. **Data Minimization & Privacy**
   - `ScanRepository.save_investigation` stores only SHA-256 hashes and structural flags for `message`, `visible_text`, `qr_payload`, and `ocr_text`—never raw sensitive text or Wi-Fi passwords.
   - `qr_scanner.py` redacts raw Wi-Fi credentials from evidence details before Gemini explanation.
   - `gemini_explainer.py` forwards only structured evidence IDs, risk summary, attack-chain stages, and limitations—never raw user messages or OCR snippets.
   - No automatic Gmail or website image scraping occurs; scans run only on explicit user click.

5. **CORS & Error Handling**
   - `main.py` restricts CORS to configured local frontend origins (`5173`/`5174`/`5175`) and `chrome-extension://*`.
   - `/api/analyze/qr` and `/api/analyze/screenshot` return sanitized `413`/`422`/`500` responses without exposing stack traces.

---

## Issues Found & Fixed During Audit
- **Corrupted ML artifact crash (`P2`)**: `message_analyzer.py` only caught `FileNotFoundError` when loading `.joblib` files; a corrupted file raised `KeyError`/`UnpicklingError`. Fixed to catch `(FileNotFoundError, OSError, ValueError, KeyError, TypeError, EOFError)` and fall back safely to rule-based analysis.
- **False-safe classification when OCR unavailable (`P2`)**: `screenshot_analyzer.py` returned `low_risk_or_benign` (`0/100`) when OCR was unavailable and no evidence was collected. Fixed to return `inconclusive`.
- **QR/Screenshot persistence gap (`P1`)**: Integrated both `/api/analyze/qr` and `/api/analyze/screenshot` with `ScanRepository.save_investigation` so incident lookup, history, and PDF export work end-to-end.
