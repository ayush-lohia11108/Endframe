# Ayush — AI & Detection Engineer Workflow
## Project: PhishGuard AI

**Role:** AI / Detection Layer Owner  
**Collaborator:** Aniket — Pydantic schema and integration  
**Status:** Implementation planned  
**Document purpose:** Define Ayush's responsibilities, execution sequence, integration contract, testing requirements, and final deliverables.

---

## 1. Role and Ownership

Ayush owns the AI and detection layer of PhishGuard AI. This layer extracts measurable signals from submitted URLs and message text, evaluates a baseline text classifier, and returns structured evidence for downstream components.

### In scope

- URL feature extraction
- Message analysis
- TF-IDF + Logistic Regression baseline
- Rule-based indicators for suspicious message patterns
- Embedded URL extraction
- Structured evidence generation
- Model evaluation and unit tests
- Integration support for Aniket

### Explicitly out of scope

- Automatically visiting, fetching, or opening submitted URLs
- Making the final phishing/maliciousness or risk decision
- Allowing Gemini to determine whether a URL or message is malicious
- Changing Aniket's Pydantic schema without agreement

**Boundary:** Ayush's modules produce features, predictions, and evidence. The downstream risk-decision component owns the final decision.

---

## 2. Workflow Overview

1. Obtain Aniket's current Pydantic input/output schema.
2. Agree on field names, types, optionality, and evidence structure.
3. Implement offline URL feature extraction.
4. Implement message preprocessing, URL extraction, and rule-based indicators.
5. Train and evaluate a TF-IDF + Logistic Regression baseline.
6. Convert outputs into Aniket-compatible structured evidence.
7. Add unit tests and edge-case handling.
8. Integrate with Aniket's pipeline.
9. Run end-to-end validation and deliver the evaluation report.

Do not finalize integration code before the schema agreement in Step 2.

---

## 3. Task 1 — URL Feature Extraction

**Suggested file:** `detection/url_features.py`

Extract URL and hostname properties without making network requests.

| Feature | Expected representation | Notes |
|---|---|---|
| Domain structure | Structured fields | Separate subdomain, registrable domain, and suffix where parsing is reliable |
| Shannon entropy | Numeric value | Calculate over the hostname or clearly documented component |
| Punycode / IDN | Boolean + relevant label | Identify internationalized domain representation |
| IP-host detection | Boolean | Detect IPv4/IPv6 literals used as hosts |
| Suspicious TLD | Boolean + matched suffix | Use a configurable, documented indicator list |
| Brand-domain similarity | Score + candidate | Treat as a heuristic signal, not proof of impersonation |

### Acceptance criteria

- No DNS lookup, HTTP request, browser launch, or URL navigation.
- Handles malformed, empty, and partially formed inputs safely.
- Normalizes hostnames consistently before feature calculation.
- Represents unavailable features explicitly rather than inventing values.
- Documents entropy input and brand-similarity method.
- Returns data in the agreed schema-compatible format.
- Includes tests for ordinary domains, subdomains, IDNs, IP hosts, and malformed URLs.

### Safety and interpretation

A suspicious TLD, high entropy, IP host, or brand similarity score is an indicator only. No individual feature establishes maliciousness.

---

## 4. Task 2 — Message Analysis

**Suggested file:** `detection/message_analyzer.py`

### A. Machine-learning baseline

- Prepare labeled message text.
- Split data into training and held-out test sets using a reproducible split.
- Build a TF-IDF vectorizer.
- Train a Logistic Regression classifier.
- Keep preprocessing and vectorization identical between training and inference.
- Return the predicted class and model score, with clear documentation of what the score means.
- Persist the fitted vectorizer and model together or in a reproducible pipeline.

### B. Rule-based indicators

Detect and report patterns such as:

- Urgency or time-pressure language
- Requests for passwords, OTPs, or other credentials
- Account verification or account-suspension claims
- Payment or financial pressure
- Embedded URLs

Keep rule-based indicators separate from model predictions. A phrase match is evidence, not a final classification.

### C. Embedded URL extraction

- Extract URL-like strings from message text.
- Preserve the extracted string for evidence and traceability.
- Do not visit, resolve, preview, or fetch extracted URLs.
- Handle multiple URLs and malformed candidates safely.

**Suggested file:** `detection/preprocessing.py` for shared text normalization and URL extraction, if that separation makes the implementation clearer.

### Acceptance criteria

- Empty and non-string input is handled safely.
- Model and rule-based outputs are separate.
- Inference uses the fitted training vectorizer.
- No network activity occurs.
- Extracted URLs are returned as data only.
- Tests cover ordinary messages, suspicious-pattern examples, multiple URLs, and empty text.

---

## 5. Task 3 — Structured Evidence Output

**Suggested file:** `detection/evidence_builder.py`

Aniket owns the Pydantic schema. Ayush must map detection results into that agreed contract rather than inventing a competing schema.

### Illustrative payload only

The following is a discussion example. Field names and types must be replaced with Aniket's actual schema.

```json
{
  "url_evidence": {
    "entropy": 3.82,
    "has_punycode": false,
    "is_ip_host": false,
    "suspicious_tld": true,
    "brand_similarity": 0.87
  },
  "message_evidence": {
    "model": "tfidf_logistic_regression",
    "prediction": "suspicious",
    "confidence": 0.91,
    "urgency_detected": true,
    "credential_request_detected": true,
    "extracted_urls": []
  }
}
```

The example values are illustrative, not measured results.

### Evidence-output requirements

- Match Aniket's exact Pydantic field names and data types.
- Distinguish model output from rule-based indicators.
- Include provenance or method labels where the schema supports them.
- Represent missing or unavailable values consistently.
- Do not include a final risk label or decision unless Aniket's contract explicitly reserves a non-decisional field for it.
- Validate generated objects against Aniket's Pydantic model.

---

## 6. Task 4 — Model Evaluation

**Suggested file:** `models/evaluate_model.py`

Evaluate the classifier on a held-out test set. Avoid evaluating only on training data.

| Metric | Purpose |
|---|---|
| Precision | Of messages predicted as phishing, how many are actually phishing? |
| Recall | Of actual phishing messages, how many are detected? |
| F1-score | Harmonic mean of precision and recall |
| Confusion matrix | Counts of true positives, false positives, true negatives, and false negatives |
| False-positive rate | Share of actual legitimate messages incorrectly flagged |

### Evaluation requirements

- Record dataset source, label definitions, and class distribution.
- Use a reproducible train/test split or documented cross-validation.
- Avoid data leakage between training and test sets.
- Report precision, recall, F1, confusion matrix, and false-positive rate.
- State the classification threshold used for reported results.
- Include limitations, especially dataset size, class imbalance, and possible distribution shift.
- Do not claim production readiness from a single benchmark.

---

## 7. Suggested Repository Structure

```text
PhishGuard_AI/
├── detection/
│   ├── url_features.py
│   ├── message_analyzer.py
│   ├── evidence_builder.py
│   └── preprocessing.py
├── models/
│   ├── train_model.py
│   ├── evaluate_model.py
│   └── artifacts/
├── tests/
│   ├── test_url_features.py
│   ├── test_message_analyzer.py
│   └── test_evidence.py
├── data/
│   └── README.md
├── reports/
│   └── model_evaluation.md
├── requirements.txt
└── README.md
```

Keep datasets and model artifacts out of version control if they are large, sensitive, or restricted. Document how authorized teammates can obtain reproducible inputs.

---

## 8. Coordination With Aniket

### Aniket's responsibilities

- Define and maintain the Pydantic input/output schema.
- Specify required and optional fields and validation constraints.
- Integrate Ayush's URL and message analysis modules.
- Validate evidence objects.
- Connect evidence to the downstream risk-decision component.

### Ayush's responsibilities

- Share proposed feature definitions and data types.
- Implement modules against the agreed contract.
- Provide sample inputs and outputs.
- Fix contract mismatches found during integration.
- Supply model evaluation results and test evidence.

### Integration checkpoints

| Checkpoint | Ayush | Aniket | Exit condition |
|---|---|---|---|
| 1. Contract agreement | Review required detection fields | Share Pydantic schema | Field names and types agreed |
| 2. Module handoff | Deliver URL and message functions | Prepare integration points | Modules run independently |
| 3. Evidence integration | Map results to schema | Validate Pydantic objects | Valid evidence accepted |
| 4. End-to-end testing | Investigate detection defects | Investigate pipeline defects | Agreed test cases pass |
| 5. Final validation | Submit metrics and limitations | Verify full pipeline | Demo-ready integrated build |

### Message to send Aniket

> Hey Aniket, I'm handling the AI/detection layer of PhishGuard AI. Please share your current Pydantic input/output schema, including the expected URL feature fields, message analysis fields, evidence structure, data types, and required/optional fields. Also let me know how model scores and rule-based indicators should be represented. I'll implement my modules against that contract so we can integrate without field mismatches.

---

## 9. Testing Checklist

### URL feature extraction

- [ ] Ordinary hostname
- [ ] Hostname with multiple subdomains
- [ ] Internationalized domain / Punycode case
- [ ] IPv4 and IPv6 host cases
- [ ] Configured suspicious TLD case
- [ ] High- and low-entropy examples
- [ ] Brand-similarity edge cases
- [ ] Malformed and empty input
- [ ] Verify no network requests are made

### Message analysis

- [ ] Ordinary legitimate message
- [ ] Urgency indicator
- [ ] Credential-request indicator
- [ ] Multiple embedded URLs
- [ ] No embedded URL
- [ ] Empty or malformed input
- [ ] Model and rule outputs remain distinct
- [ ] Inference uses the fitted vectorizer

### Evidence and integration

- [ ] Evidence matches Aniket's exact schema
- [ ] Required fields are present
- [ ] Optional and missing values are handled
- [ ] Pydantic validation succeeds
- [ ] No final risk decision is produced by Ayush's module
- [ ] No automatic URL visits occur

---

## 10. Final Deliverables

By the end of the hackathon, Ayush should hand over:

1. `url_features.py` — offline URL feature extraction.
2. `message_analyzer.py` — ML and rule-based message analysis.
3. `preprocessing.py` — shared preprocessing and embedded URL extraction, if used.
4. `evidence_builder.py` — schema-compatible evidence generation.
5. `train_model.py` — reproducible baseline training.
6. `evaluate_model.py` — evaluation metrics and confusion matrix.
7. Unit tests for URL, message, and evidence modules.
8. `model_evaluation.md` — metrics, threshold, dataset notes, and limitations.
9. Integration examples validated against Aniket's Pydantic schema.

---

## 11. Definition of Done

Ayush's work is complete when:

- URL features are extracted without visiting submitted URLs.
- Message analysis returns model predictions and rule-based indicators separately.
- The TF-IDF + Logistic Regression baseline is reproducibly trained and evaluated.
- Precision, recall, F1, confusion matrix, and false-positive rate are reported.
- Evidence validates against Aniket's current Pydantic schema.
- Unit and integration tests pass for agreed cases.
- The detection layer does not make the final risk decision.
- Gemini does not determine maliciousness.
- Known limitations are documented for the hackathon demo.

**Immediate next action:** Obtain Aniket's exact Pydantic schema and agree on the evidence contract before implementing the integration layer.
