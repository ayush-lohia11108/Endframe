# Message Classifier Evaluation Report

- **Model version:** `tfidf-logreg-v1`
- **Architecture:** `TfidfVectorizer` + `LogisticRegression`
- **Classification threshold (`P(phishing)`):** `0.50`
- **Dataset:** phishguard_synthetic_baseline_v1 — Curated synthetic PhishGuard AI training messages (ENDFRAME)
- **Label definitions:** phishing = social-engineering / credential / payment lure; legitimate = ordinary benign communication
- **Train split size:** 75 ({'phishing': 38, 'legitimate': 37})
- **Held-out test split size:** 25 ({'phishing': 12, 'legitimate': 13})

## Held-Out Test Metrics

| Metric | Value |
|---|---|
| Precision (phishing) | 1.0000 |
| Recall (phishing) | 0.9167 |
| F1-score (phishing) | 0.9565 |
| False-Positive Rate | 0.0000 |

## Confusion Matrix (`labels = [legitimate, phishing]`)

| Actual \ Predicted | Legitimate | Phishing |
|---|---|---|
| **Legitimate** | 13 (TN) | 0 (FP) |
| **Phishing** | 1 (FN) | 11 (TP) |

## Limitations

- Evaluated on a small synthetic English-only MVP corpus; metrics do not establish production readiness.
- Real-world phishing messages evolve rapidly and may exhibit domain/vocabulary shift not captured in the baseline dataset.
- Model confidence is used only as a supporting signal alongside deterministic rules and URL indicators.
