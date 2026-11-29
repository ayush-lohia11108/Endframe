# PhishGuard AI — ML Model & Pipeline Audit

**Branch:** `feat/threat-intelligence`  
**Audit Date:** 2026-11-29  

---

## 1. System Component Classification

| Component | Module / Path | Classification | Notes |
| --- | --- | --- | --- |
| Static URL ML Classifier | `backend/ml/train_url_model.py`, `backend/app/services/url_ml_scorer.py` | **Trainable ML Model** | `RandomForestClassifier` (35 lexical/structural/brand features via `ml/url_features.py`). |
| Hybrid Message Classifier | `backend/ml/train_message_model.py`, `backend/app/services/message_analyzer.py` | **Trainable ML Model** | 3-class (`ham`/`spam`/`phishing`) `FeatureUnion` (word TF-IDF + char TF-IDF + 7 explainable features) + `LogisticRegression`. |
| Legacy Message Seed Model | `backend/models/artifacts/tfidf_logreg_v1.joblib` | **Trainable ML Model (Legacy)** | Binary TF-IDF + LogisticRegression trained on 60-sample `TRAINING_CORPUS`. Retained for backwards compatibility. |
| Static URL Lexical & Structural Analyzer | `backend/app/services/url_analyzer.py` | **Rule-Based Detection** | Offline URL validation, Shannon entropy, IP/IDN/punycode, suspicious TLD, and feature extraction. |
| Brand Impersonation Analyzer | `backend/app/services/brand_analyzer.py` | **Rule-Based Detection** | Edit-distance typosquatting, homograph/confusable detection, and brand keyword checks against `BRAND_SEEDS`. |
| Attack-Chain Correlator | `backend/app/services/attack_chain.py` | **Rule-Based Detection** | Deterministic graph correlation and attacker-intent hypothesis generation. |
| Deterministic Risk & Confidence Engine | `backend/app/services/risk_engine.py` | **Deterministic Risk Engine** | LLM-independent scoring with `(source, category)` deduplication, ML-only risk cap (`45`), and separate confidence calculation. |
| QR Code Scanner | `backend/app/services/qr_scanner.py` | **Computer Vision / Static** | OpenCV `QRCodeDetector` + payload classification + offline URL/brand/risk pipeline. |
| Screenshot OCR & Visual Similarity | `backend/app/services/screenshot_analyzer.py` | **Computer Vision / OCR** | Pillow + Tesseract OCR (with RapidOCR ONNX fallback) + `imagehash.phash` against `brand_assets`. |
| Passive OSINT Enrichment | `backend/app/services/osint_enrichment.py` | **External Intelligence** | Passive RDAP, DNS, crt.sh, URLhaus, VirusTotal, OpenPhish lookups (not invoked during ML training/inference). |
| Gemini Explainer | `backend/app/services/gemini_explainer.py` | **External Intelligence (with Rule Fallback)** | Generates evidence-grounded summaries from structured context only; deterministic fallback when offline. |

---

## 2. Existing Trainable ML Models & Artifacts

| Artifact | Model Name / Version | Algorithm | Features | Split Sizes (Train/Val/Test) | Status Before Audit |
| --- | --- | --- | --- | --- | --- |
| `backend/models/artifacts/url_classifier_v2.joblib` | `url_static_classifier` / `url-classifier-v2` | `RandomForestClassifier` (250 trees, `max_depth=24`, `min_samples_leaf=2`, `class_weight="balanced"`) | 35 static URL features (`URL_FEATURE_NAMES`) | 8,309 / 1,515 / 1,592 | Trained; test FPR `17.27%`, ROC-AUC / PR-AUC / calibration missing; `url_eval_report.json` had a pytest temp `artifact_path`. |
| `backend/models/artifacts/message_classifier_v2.joblib` | `message_hybrid_classifier` / `message-hybrid-v2` | `LogisticRegression` (`class_weight="balanced"`, `max_iter=1000`) | Word TF-IDF (1–2, 10k) + Char TF-IDF (3–5, 15k) + 7 explainable features | 4,057 / 870 / 870 | Trained; test acc `96.67%`, phishing F1 `91.72%`, phishing FPR `0.76%`; ROC-AUC / PR-AUC / calibration missing. |
| `backend/models/artifacts/url_baseline_v1.joblib` | Legacy URL baseline | `RandomForestClassifier` | 35 static URL features | — | Superseded by `url_classifier_v2.joblib`. |
| `backend/models/artifacts/tfidf_logreg_v1.joblib` | `message_tfidf_logreg` / `tfidf-logreg-v1` | `LogisticRegression` | Word TF-IDF (1–2, 5k) | 45 / 15 | Legacy seed model; superseded by `message_classifier_v2.joblib`. |

---

## 3. Identified Gaps & Reproducibility Findings
1. **No single orchestration script**: `train_url_model.py` and `train_message_model.py` were run independently; `backend/ml/train_all_models.py` did not exist.
2. **Missing evaluation & calibration metrics**: `ml/evaluation.py` lacked `ROC-AUC`, `PR-AUC`, and `Brier score` / calibration analysis.
3. **High URL Test FPR (`17.27%`)**: `RandomForestClassifier` with `class_weight="balanced"` and `max_depth=24` at default threshold `0.50` over-flagged legitimate URLs (`152 / 880` false positives on `url_test.parquet`).
4. **Non-atomic artifact writes**: `joblib.dump` wrote directly to target paths instead of writing to a temp file and atomically replacing only after validation passes.
5. **Report path hygiene**: `url_eval_report.json` contained a temporary pytest artifact path from an earlier test run.
