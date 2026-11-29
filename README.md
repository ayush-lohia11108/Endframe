# PhishGuard AI (Endframe)

Explainable multi-channel phishing detection & **PhishingDNA** threat intelligence platform (`backend/`, `frontend/`, and Manifest V3 `extension/`).

## Key Features
- **URL Scanner**: Offline lexical, structural, Shannon entropy, punycode/IDN, suspicious TLD, brand typosquatting/homograph, and Random Forest ML analysis (`POST /api/analyze/url`).
- **Message Scanner**: Hybrid word/char TF-IDF + Logistic Regression ML classifier and social-engineering rule extraction for urgency, credentials/OTPs, financial demands, and job/attachment scams (`POST /api/analyze/message`).
- **QR Code Scanner**: Static OpenCV QR decoding (PNG/JPEG, ≤ 5 MB) with 10-category payload classification (`http_url`, `dangerous_uri`, `upi_payment`, `wifi_config`, `vcard`, etc.) without visiting destinations (`POST /api/analyze/qr`).
- **Screenshot Scanner**: Tesseract OCR + offline RapidOCR fallback, multi-URL extraction, `pHash` visual brand similarity, and message ML/rule correlation (`POST /api/analyze/screenshot`).
- **Full Investigation & PhishingDNA**: Correlated attack graph, separated risk score (`0–100`) and confidence, passive OSINT enrichment (RDAP, DNS, crt.sh, URLhaus, optional VirusTotal/OpenPhish), plain-language Gemini/fallback explanation, history, and PDF export (`POST /api/investigate`, `GET /api/reports/{incident_id}/pdf`).
- **Chrome Extension (MV3)**: Current-page URL scan, right-click link scan, user-initiated Gmail email scan, and right-click **"Scan image with PhishGuard AI"** + popup page-image picker.

## Architecture & Tech Stack
- **Backend**: Python 3.13, FastAPI, Pydantic v2, SQLAlchemy (MySQL 8.4 with in-memory SQLite fallback), scikit-learn, OpenCV, Pillow, pytesseract, rapidocr-onnxruntime, imagehash, ReportLab.
- **Frontend**: React 19, TypeScript, Vite 6, Tailwind CSS 4, Lucide icons, Vitest + Testing Library.
- **Extension**: Chrome Manifest V3 (`background.js`, `image_scanner.js`, `gmail_scanner.js`, `popup.js`).

## Windows PowerShell Quick Start

### 1. Check for Port Conflicts (Optional)
```powershell
Get-NetTCPConnection -LocalPort 8000,5173 -ErrorAction SilentlyContinue | Select-Object LocalAddress, LocalPort, State, OwningProcess
```

### 2. Start Backend (`http://127.0.0.1:8000`)
```powershell
cd c:\Users\akhil\Downloads\Hackathon\Endframe\backend
.\.venv\Scripts\uvicorn.exe app.main:app --host 127.0.0.1 --port 8000
```
- Health check: `Invoke-RestMethod http://127.0.0.1:8000/api/health`
- Interactive API docs (Swagger): `http://127.0.0.1:8000/docs`

### 3. Start Frontend (`http://127.0.0.1:5173`)
```powershell
cd c:\Users\akhil\Downloads\Hackathon\Endframe\frontend
npm install
npm run dev
```
*(CORS in `backend/app/main.py` allows `localhost`/`127.0.0.1` on ports `5173`, `5174`, and `5175`.)*

### 4. Load / Reload Chrome Extension (Manifest V3)
1. Open `chrome://extensions` → Enable **Developer mode** → **Load unpacked** → select `c:\Users\akhil\Downloads\Hackathon\Endframe\extension`.
2. After reloading the extension, refresh any open Gmail tab (`F5`) before clicking **Scan Email with PhishGuard AI**.

## Environment Variables (`backend/.env`)
- `GEMINI_API_KEY` *(optional)* — enables Gemini structured explanations (falls back to deterministic plain-language templates if omitted).
- `VT_API_KEY` *(optional)* — enables VirusTotal passive URL reputation lookup during `/api/investigate`.
- `DATABASE_URL` *(optional)* — MySQL 8.4 connection string (falls back to in-memory SQLite if unavailable).

## Test & Training Commands
```powershell
# Backend tests & lint
cd c:\Users\akhil\Downloads\Hackathon\Endframe\backend
.\.venv\Scripts\python.exe -m pytest tests -v
.\.venv\Scripts\ruff.exe check app/ ml/

# Reproducible ML training
.\.venv\Scripts\python.exe ml/train_all_models.py --no-db

# Frontend tests & build
cd c:\Users\akhil\Downloads\Hackathon\Endframe\frontend
npm test
npm run build

# Extension unit tests
cd c:\Users\akhil\Downloads\Hackathon\Endframe
node --test extension/tests/image_scanner.test.mjs extension/tests/gmail_scanner.test.mjs
```

## Known Limitations
See [docs/KNOWN_LIMITATIONS.md](docs/KNOWN_LIMITATIONS.md) for full details on static inspection boundaries, optional API keys, OCR/pHash constraints, and database fallback behavior.
