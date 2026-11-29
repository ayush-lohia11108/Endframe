# PhishGuard AI — ML Training & Evaluation Report

**Branch:** `feat/threat-intelligence`  
**Generated:** 2026-11-29  
**Random Seed:** `42`  
**Environment:** Python `3.13.14`, scikit-learn `1.9.1`

---

## 1. Dataset Summary & Leakage Prevention

| Pipeline | Raw Rows | Clean Rows | Train / Val / Test | Splitting & Leakage Prevention |
| --- | --- | --- | --- | --- |
| **URL Classifier** (`Training.parquet` + `Testing.parquet`) | 11,430 | 11,416 (5,715 legit / 5,701 phish) | 8,309 / 1,515 / 1,592 | `GroupShuffleSplit` on `registered_domain` (`6,634` unique domain groups). **0** exact URL or domain-group overlap across splits. |
| **Message Classifier** (`Dataset_5971.csv`) | 5,971 | 5,797 (4,834 ham / 528 phish / 435 spam) | 4,057 / 870 / 870 | Case/whitespace deduplication + conflicting-label removal (`34`), then stratified split. **0** text overlap across splits. |

See `docs/ML_DATASET_AUDIT.md` for full dataset quality metrics.

---

## 2. Feature Extraction & Algorithms

- **URL Classifier (`url-classifier-v2`)**:
  - **Algorithm**: `RandomForestClassifier` (`n_estimators=250`, `max_depth=24`, `min_samples_leaf=2`, `class_weight="balanced"`, `random_state=42`).
  - **Features**: 35 strictly offline lexical, structural, entropy, and brand features (`ml/url_features.py`: `URL_FEATURE_NAMES`).
  - **Selection Criterion**: Highest validation F1, tie-broken by lowest validation FPR and highest validation accuracy (`random_forest` beat `logistic_regression` on validation: F1 `0.8006` vs `0.7344`, ROC-AUC `0.9091` vs `0.8466`).
- **Message Classifier (`message-hybrid-v2`)**:
  - **Algorithm**: `LogisticRegression` (`C=1.0`, `max_iter=1000`, `class_weight="balanced"`, `random_state=42`).
  - **Features**: `FeatureUnion` of word n-gram TF-IDF (`1–2`, 10k), char_wb TF-IDF (`3–5`, 15k), and 7 explainable features (`MessageExplainableFeatureExtractor`).
  - **Selection Criterion**: Highest validation `phishing` F1 (`logistic_regression` beat `complement_nb`: phishing F1 `0.9182` vs `0.8690`, ROC-AUC `0.9965` vs `0.9932`).

---

## 3. Calibration & Threshold Selection

- **URL Classifier**:
  - Validation Brier score: `0.1196` (Test Brier score: `0.1333`), indicating well-calibrated probability estimates without requiring post-hoc isotonic wrapping (which slightly degraded validation FPR from `0.1031` to `0.1247`).
  - **Threshold Selection**: Validation sweep showed moving the classification threshold from `0.50` to `0.55` reduced validation FPR from `0.1031` to `0.0815` (`Prec=0.8803`, `Rec=0.7342`), while keeping `to_url_ml_evidence` evidence-emission threshold at `0.65` (`Prec=0.9165`, `FPR=0.0504` on validation).
- **Message Classifier**:
  - Validation Brier score (`phishing` vs rest): `0.0137` (Test Brier score: `0.0138`).
  - `C=1.0` achieved the best validation balance (`PhishF1=0.9182`, `FPR=0.0088`).

---

## 4. Previous vs New Model Comparison (Held-Out Test Set)

> Note: Message metrics below report **overall accuracy** and **phishing-class Precision, Recall, F1, FPR, ROC-AUC, and PR-AUC** (macro F1 is `0.8901`).

| Metric | Previous URL (`th=0.50`) | New URL (`th=0.55`) | Previous Message | New Message |
| --- | --- | --- | --- | --- |
| Accuracy | 0.8103 | **0.8122** | 0.9667 | 0.9667 |
| Precision | 0.7871 | **0.8087** | 0.9231 | 0.9231 |
| Recall | **0.7893** | 0.7598 | 0.9114 | 0.9114 |
| F1 | **0.7882** | 0.7835 | 0.9172 | 0.9172 |
| FPR | 0.1727 | **0.1455** | 0.0076 | 0.0076 |
| ROC-AUC | Not measured | **0.8893** | Not measured | **0.9903** |
| PR-AUC | Not measured | **0.8720** | Not measured | **0.9601** |

### Test Confusion Matrices
- **URL (`["legitimate", "phishing"]`)**: `[[752, 128], [171, 541]]` (reduced false positives from `152` to `128` out of `880` legitimate URLs).
- **Message (`["ham", "spam", "phishing"]`)**: `[[725, 0, 1], [16, 44, 5], [1, 6, 72]]`.

---

## 5. Known Limitations
1. Static URL features cannot inspect live page DOM, redirects, or domain registration age (handled separately by passive OSINT and `risk_engine.py`).
2. `Dataset_5971.csv` is primarily SMS/short-message phishing (`ham` 83.4%, `phishing` 9.1%, `spam` 7.5%), so long-form email phishing relies on both ML probability and deterministic rules in `message_analyzer.py`.
3. Probability thresholds (`0.55` for URL prediction, `0.65` for emitting supporting `EvidenceItem`s) are tuned on static splits; ML signals remain bounded supporting evidence (`MAX_ML_ONLY_RISK_SCORE = 45`) and never act as sole phishing proof.

---

## 6. Reproduction Commands (Windows PowerShell)

```powershell
cd c:\Users\akhil\Downloads\Hackathon\Endframe\backend
.\.venv\Scripts\python.exe ml/train_all_models.py --no-db
```
