# PhishGuard AI — Release Notes (`feat/threat-intelligence`)

**Release Date:** 2026-11-29  

## Highlights
- **Complete QR Code Scanner**: Drag-and-drop PNG/JPEG upload, magic-byte & 5 MB validation, multi-pass OpenCV decoding (including quality retries and multi-QR rejection), 10-category payload security classification, Wi-Fi credential masking, and full `ScanRepository` persistence + PDF export.
- **Complete Screenshot OCR & Visual Similarity Scanner**: Drag-and-drop upload with image dimensions, decompression-bomb guard, Tesseract OCR + local offline `rapidocr-onnxruntime` fallback, multi-URL static analysis, cached `pHash` brand comparison, message ML + rule integration, and `ScanRepository` persistence + PDF export.
- **Chrome Extension Web Image Scanning**: Right-click **"Scan image with PhishGuard AI"** context menu + popup **"Scan Image on Current Page"** thumbnail picker, streaming 5 MB size guard, PNG/JPEG magic-byte validation, `data:`/`blob:`/`http(s):` support, and direct `PhishingDNAReport` rendering.
- **Plain-Language Threat Explanations**: Updated `gemini_explainer.py` fallback narratives to explain risk scores and scam indicators in clear, everyday language.
- **Reproducible ML Training & Evaluation**: Added `backend/ml/train_all_models.py`, ROC-AUC / PR-AUC / Brier score metrics, atomic artifact replacement, and reduced URL classifier held-out test FPR from `17.27%` to `14.55%` (`ROC-AUC: 0.8893`).
