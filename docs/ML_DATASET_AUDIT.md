# PhishGuard AI — Dataset Quality & Leakage Audit

**Branch:** `feat/threat-intelligence`  
**Audit Date:** 2026-11-29  

---

## 1. URL Dataset (`Training.parquet` + `Testing.parquet`)

### Raw Dataset Summary
- **Source files**: `backend/data/raw/Training.parquet`, `backend/data/raw/Testing.parquet`
- **Total raw records**: `11,430`
- **Raw class distribution**: `5,715` legitimate (`50.0%`), `5,715` phishing (`50.0%`)
- **Missing values**: `0` across all `89` columns
- **Exact duplicate `url` strings (raw)**: `1`
- **Note on raw columns**: The raw parquet files include 87 precomputed columns (including HTML/external-DOM/WHOIS columns). `ml/clean_and_split.py` intentionally uses **only** `url` and `status` and recomputes strictly offline lexical/structural/brand features via `ml/url_features.py` so training matches production static inference with zero runtime HTML/WHOIS dependency.

### Cleaning & Domain-Aware Splitting (`ml/clean_and_split.py`)
- **Conflicting-label URLs removed**: `0`
- **Normalized URL duplicates removed**: `14`
- **Final clean records**: `11,416` (`5,715` legitimate, `5,701` phishing)
- **Unique registered domain groups**: `6,634`
- **Splitting strategy**: `GroupShuffleSplit` grouped by `domain_group` (`registered_domain` or hostname/IP fallback), `random_state=42`:
  - `url_train.parquet`: `8,309` (`4,308` phishing, `4,001` legitimate)
  - `url_val.parquet`: `1,515` (`681` phishing, `834` legitimate)
  - `url_test.parquet`: `1,592` (`712` phishing, `880` legitimate)

### Leakage Verification
- `exact_url_train_val_overlap`: **0**
- `exact_url_train_test_overlap`: **0**
- `exact_url_val_test_overlap`: **0**
- `domain_train_val_overlap`: **0**
- `domain_train_test_overlap`: **0**
- `domain_val_test_overlap`: **0**

---

## 2. Message Dataset (`Dataset_5971.csv`)

### Raw Dataset Summary
- **Source file**: `backend/data/raw/Dataset_5971.csv`
- **Total raw records**: `5,971`
- **Columns**: `LABEL`, `TEXT`, `URL`, `EMAIL`, `PHONE`
- **Missing values**: `0`
- **Label inconsistencies found**: Mixed casing/synonyms (`ham`: `4,844`, `Smishing`: `616`, `spam`: `466`, `Spam`: `23`, `smishing`: `22`), normalized via `MESSAGE_LABEL_MAP` to `ham`, `spam`, `phishing`.
- **Exact raw text duplicates**: `22`

### Cleaning & Stratified Splitting (`ml/clean_and_split.py`)
- **Conflicting-label texts removed (case/whitespace-normalized)**: `34`
- **Normalized duplicates removed**: `106`
- **Final clean records**: `5,797`
  - `ham`: `4,834` (`83.39%`)
  - `phishing`: `528` (`9.11%`)
  - `spam`: `435` (`7.50%`)
- **Splitting strategy**: Stratified `train_test_split` (`random_state=42`):
  - `msg_train.parquet`: `4,057` (`3,382` ham, `370` phishing, `305` spam)
  - `msg_val.parquet`: `870` (`726` ham, `79` phishing, `65` spam)
  - `msg_test.parquet`: `870` (`726` ham, `79` phishing, `65` spam)

### Leakage Verification
- `text_train_val_overlap`: **0**
- `text_train_test_overlap`: **0**
- `text_val_test_overlap`: **0**
- **Class imbalance note**: `phishing` is `9.11%` of the dataset; therefore `LogisticRegression(..., class_weight="balanced")` and `phishing` F1 / PR-AUC / FPR are prioritized over raw accuracy alone.
