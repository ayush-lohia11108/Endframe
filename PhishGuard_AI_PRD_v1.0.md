# PhishGuard AI --- Product Requirements Document (PRD)

**Version:** 1.0\
**Status:** Finalised MVP scope\
**Team:** ENDFRAME\
**Hackathon:** 13th Protocol --- An AI Hackathon 2026\
**Repository:** https://github.com/endframe-exe/Hackathon

------------------------------------------------------------------------

## 1. Product Overview

### 1.1 Product name

**PhishGuard AI**

### 1.2 Tagline

**Understand the attack. Expose its DNA. Prevent the threat.**

### 1.3 Product vision

PhishGuard AI is an explainable, multi-channel phishing intelligence and
prevention platform. It analyses suspicious URLs, messages, QR codes and
user-provided screenshots; correlates the resulting evidence; explains
the likely attack strategy; and recommends protective actions.

The product should do more than return a binary *safe* or *malicious*
label. Its central value is an evidence-grounded explanation that helps
users understand why an item is suspicious and what they should do next.

### 1.4 Problem statement

Phishing attempts reach users through multiple channels and frequently
imitate trusted brands or services. Basic detectors may provide a label
without explaining the indicators behind it. Users need a practical way
to inspect suspicious content, understand the evidence and take
appropriate action without opening potentially harmful destinations.

### 1.5 Proposed solution

A responsive web application, supported by a browser extension, that
provides: - URL and message analysis. - Brand impersonation
indicators. - QR-code decoding and destination analysis. - Basic
screenshot-based visual analysis. - An evidence-correlated **Phishing
DNA** report. - Scan history and downloadable PDF reports. - Protective
recommendations.

------------------------------------------------------------------------

## 2. Goals and Non-Goals

### 2.1 MVP goals

1.  Accept suspicious URLs and message text for analysis.
2.  Analyse QR codes without opening their decoded destinations.
3.  Analyse manually uploaded screenshots using OCR and basic image
    similarity.
4.  identify possible brand impersonation using a curated brand/domain
    database and domain similarity checks.
5.  Produce a transparent risk assessment supported by recorded
    evidence.
6.  Use an LLM to explain evidence, not to decide whether an item is
    malicious.
7.  Present clear recommended actions.
8.  Support guest scans and optional authenticated scan history.
9.  Provide a Chrome/Edge browser extension for user-initiated checks.

### 2.2 Non-goals for the MVP

-   Automatically browsing, crawling or opening submitted URLs.
-   Automatically capturing screenshots of websites.
-   A custom-trained visual phishing model.
-   Automatic browser navigation blocking as a launch requirement.
-   Parsing `.eml` or PDF message files.
-   Non-English analysis.
-   A separate public-facing admin panel.
-   Microservices, Redis, vector databases or a distributed processing
    architecture.

------------------------------------------------------------------------

## 3. Target Users and Use Cases

### 3.1 Target users

-   Everyday users who receive suspicious links or messages.
-   Students and professionals who want to verify unfamiliar links.
-   Users who encounter QR codes in messages, posters or documents.
-   Users who want an understandable explanation rather than only a
    detection label.

### 3.2 Primary use cases

1.  A user pastes a URL and receives a risk assessment with supporting
    indicators.
2.  A user pastes a message and receives an analysis of suspicious
    language, links and patterns.
3.  A user uploads a QR-code image; the system decodes its payload and
    analyses any URL without opening it.
4.  A user uploads a screenshot; the system extracts text and checks
    basic visual similarity against curated brand assets.
5.  A user reviews the Phishing DNA report and follows its recommended
    protective actions.
6.  An authenticated user revisits or deletes saved scan history.
7.  A user invokes the browser extension to submit a URL for analysis.

------------------------------------------------------------------------

## 4. Functional Requirements

### FR-01: Home and application entry

-   Provide a responsive home page explaining the product and its
    capabilities.
-   Provide a clear entry point to the scanner/dashboard.
-   Explain that results are indicators and not a guarantee of safety.

### FR-02: URL scanner

-   Accept a URL as text.
-   Validate and normalize input safely.
-   Perform static URL and domain analysis; do not automatically open or
    crawl the submitted destination.
-   Extract indicators including domain structure, Shannon entropy,
    punycode/IDN, possible homograph patterns, IP-host usage and
    suspicious TLD indicators.
-   Use optional VirusTotal URL reputation lookup when configured.
-   Return a structured result containing risk level, score, evidence
    and recommendations.

### FR-03: Message scanner

-   Accept pasted message text and `.txt` uploads.
-   Apply a baseline text classifier using TF-IDF and Logistic
    Regression.
-   Inspect links and suspicious patterns contained in the text.
-   Return structured evidence and a risk assessment.
-   `.eml` and PDF parsing are out of scope for the MVP.

### FR-04: Brand impersonation analysis

-   Maintain a curated brand database and associated legitimate
    domains/assets.
-   Compare the submitted domain with known brand domains using domain
    similarity.
-   Consider IDN/punycode and homograph indicators.
-   Where screenshot analysis is supplied, compare extracted brand text
    and basic visual similarity against available brand assets.
-   Treat similarity as an indicator, not proof of impersonation.

### FR-05: QR-code scanner

-   Accept PNG/JPG image uploads.
-   Decode QR payloads using OpenCV `QRCodeDetector`.
-   Identify whether the payload contains a URL or another payload type.
-   If a URL is decoded, pass it through URL analysis.
-   Never automatically open the decoded destination.

### FR-06: Screenshot / visual analysis

-   Accept manually uploaded PNG/JPG screenshots.
-   Apply OCR using Tesseract.
-   Use basic image similarity techniques with OpenCV, Pillow and
    ImageHash where appropriate.
-   Compare visible text and visual indicators with curated brand
    references.
-   Do not claim that this is a custom vision model or definitive visual
    verification.

### FR-07: Risk engine

-   Calculate risk using deterministic, explainable rules and evidence.
-   Use ML predictions as supporting signals, not as the sole
    decision-maker.
-   Keep the risk calculation separate from LLM-generated narrative.
-   Record the evidence that contributed to the result.
-   Avoid unsupported certainty; communicate uncertainty and
    limitations.

### FR-08: Phishing DNA report

The Phishing DNA layer correlates evidence from the analysis modules
into a structured report. It is an evidence aggregation and explanation
layer, not a separate classifier.

A report should contain: - Overall risk score and severity. - Threat
classification, where supported by evidence. - Detected indicators and
their explanations. - Possible impersonated brand, when supported. -
Evidence-to-risk reasoning. - Likely attack strategy, clearly labelled
as an inference. - Recommended protective actions. - Limitations and
uncertainty.

Gemini may generate the natural-language explanation from supplied
evidence. The LLM must not invent findings, override the deterministic
risk engine or independently declare an item malicious. Validate
generated claims against evidence identifiers and provide a
deterministic fallback if the LLM is unavailable.

### FR-09: Scan history and reports

-   Allow guest users to scan without creating an account.
-   Guest scan data should be temporary.
-   Support optional Google OAuth for account-based history.
-   Store registered users' scan metadata and reports in MySQL.
-   Allow users to delete saved history.
-   Allow PDF report download.
-   Do not create public share links.

### FR-10: Dashboard

Display: - Total scans. - Threats detected. - Risk-level distribution. -
Recent scan activity.

Dashboard figures must be derived from the user's available scan
records.

### FR-11: Browser extension

-   Support Chrome and Microsoft Edge using Manifest V3.
-   Use TypeScript with React/Vite for the extension UI where
    appropriate.
-   Reuse the existing FastAPI backend.
-   MVP interaction: user-initiated URL check, including a manual or
    right-click/click-to-scan action.
-   Automatic navigation protection may be considered after testing; it
    is not an MVP acceptance requirement.

### FR-12: API

Initial API routes: - `GET /api/health` - `POST /api/analyze/url` -
`POST /api/analyze/message` - `GET /api/history`

Add corresponding QR and screenshot analysis routes when those modules
are implemented. Use JSON request/response contracts and consistent
error responses.

------------------------------------------------------------------------

## 5. User Experience and Interface Requirements

### 5.1 Main application areas

-   Home / landing page.
-   Scanner entry area.
-   URL and message scanner.
-   QR scanner.
-   Screenshot analyzer.
-   Results and Phishing DNA breakdown.
-   Scan history drawer/page.
-   Dashboard.
-   Account sign-in and account history controls.

### 5.2 Result presentation

Results should make the following easy to distinguish: - Overall
severity and score. - Evidence actually detected. - Explanations and
inferences. - External reputation lookup status, including unavailable
or rate-limited status. - Recommended next steps. - Analysis
limitations.

Do not use colour alone to communicate risk; include text labels and
accessible contrast.

### 5.3 Upload constraints

-   Images: PNG/JPG, maximum 5 MB.
-   Text files: TXT, maximum 1 MB.
-   Validate file type and content on the server; do not trust filename
    extensions alone.

### 5.4 Language

English-only MVP.

------------------------------------------------------------------------

## 6. Technical Architecture

### 6.1 High-level architecture

``` text
React Web App ───────────────┐
                             ├── HTTP REST / JSON ──> FastAPI Backend
Chrome/Edge Extension ───────┘                           |
                                                         |
                  ┌──────────────────────────────────────┤
                  |                 |                    |
             URL Analysis      Message Analysis     QR / Visual
                  |                 |                    |
             Brand Checks      ML Classifier       OCR / Similarity
                  └─────────────────┬────────────────────┘
                                    |
                         Evidence + Risk Engine
                                    |
                         Phishing DNA Aggregator
                                    |
                         Gemini Explanation Layer
                                    |
                              MySQL Storage
```

### 6.2 Architecture principles

-   Use a modular monolithic FastAPI backend.
-   Keep analysis modules separated by responsibility.
-   Communicate between frontend and backend through REST APIs.
-   Use Pydantic models for request and response validation.
-   Use deterministic risk logic and evidence records as the source of
    truth.
-   Keep external API integrations optional and resilient.
-   Start with synchronous processing; add background jobs only if
    measured workload requires them.

------------------------------------------------------------------------

## 7. Technology Stack

  Layer                      Selected technology
  -------------------------- ------------------------------------------
  Web frontend               React 19, Vite 8, Tailwind CSS
  Frontend language          TypeScript
  Backend                    Python 3.13, FastAPI, Uvicorn
  Validation/configuration   Pydantic, Pydantic Settings
  ML and data                scikit-learn, pandas, NumPy, joblib
  URL/domain analysis        `tldextract`, `dnspython`
  External reputation        VirusTotal API v3 via async `httpx`
  Database                   MySQL 8.4 LTS
  ORM and migrations         SQLAlchemy, PyMySQL, Alembic
  Visual analysis            OpenCV, Pillow, ImageHash, Tesseract OCR
  LLM explanation            Gemini API
  Browser extension          Chrome/Edge Manifest V3, TypeScript
  Testing                    pytest, httpx
  Code quality               Ruff
  Version control            Git and GitHub

Use pinned dependency versions and commit lockfiles. Do not install
unpinned latest packages on every teammate machine.

------------------------------------------------------------------------

## 8. Data and Model Strategy

### 8.1 URL model

-   Evaluate baseline Random Forest and Logistic Regression models.
-   Select based on validation results rather than assumption.
-   Use engineered URL/domain features alongside deterministic
    indicators.

### 8.2 Message model

-   Use TF-IDF features with a Logistic Regression baseline.

### 8.3 Data sources

Planned sources include: - PhishTank. - URLhaus, with malware and
phishing labels kept distinct. - Supplementary UCI/Kaggle datasets where
licensing and quality are suitable. - Curated ENDFRAME
brand-impersonation examples.

Dataset provenance, labels, collection dates and preprocessing should be
documented. Avoid data leakage between training and test sets.

### 8.4 Evaluation

Evaluate with: - Precision. - Recall. - F1 score. - Confusion matrix. -
False-positive rate.

Use a separate test set. Do not present accuracy as the only performance
measure or make unsupported performance claims.

------------------------------------------------------------------------

## 9. Data Model --- Initial Entities

The initial database design may include:

  -----------------------------------------------------------------------
  Entity                              Purpose
  ----------------------------------- -----------------------------------
  `users`                             Authenticated user identity and
                                      account metadata

  `scans`                             Scan type, timestamp, status and
                                      overall result

  `scan_inputs`                       Sanitised input metadata required
                                      for the report

  `scan_evidence`                     Individual indicators and evidence
                                      values

  `phishing_reports`                  Structured Phishing DNA report and
                                      recommendations

  `brands`                            Curated brand records

  `brand_domains`                     Legitimate domains associated with
                                      brands

  `brand_assets`                      Reference assets used for
                                      comparison

  `threat_indicators`                 External reputation/intelligence
                                      observations

  `model_metadata`                    Model version and evaluation
                                      metadata
  -----------------------------------------------------------------------

Apply data minimisation. Do not retain raw user content unless required
for an explicitly communicated feature and covered by the product's
privacy approach.

------------------------------------------------------------------------

## 10. Security, Privacy and Reliability

1.  **No automatic URL opening:** Submitted URLs and QR destinations
    must not be opened automatically.
2.  **SSRF protection:** Do not fetch arbitrary user-supplied URLs from
    the backend without strict network, redirect, DNS and destination
    controls. Prefer reputation APIs for external checks.
3.  **Input validation:** Validate URLs, text, request sizes and
    uploaded file contents.
4.  **File safety:** Enforce upload limits and verify actual file
    formats.
5.  **Secrets:** Store API keys and database credentials in backend
    environment variables; never commit `.env` files or expose secrets
    in frontend bundles.
6.  **CORS:** Allow only the required frontend origins in deployed
    environments.
7.  **Rate limiting:** Protect public scan endpoints and external API
    quotas.
8.  **LLM safety:** Treat submitted messages, page text and OCR output
    as untrusted data. Resist prompt injection and constrain the model
    to supplied evidence.
9.  **Report validation:** Check generated claims against evidence
    before displaying them.
10. **Privacy:** Minimise stored content, explain retention, and support
    deletion of saved history.
11. **Graceful degradation:** If VirusTotal or Gemini is unavailable or
    rate-limited, continue with local analysis and clearly report the
    missing integration result.
12. **Logging:** Avoid logging API keys, credentials or unnecessary raw
    user-submitted content.

------------------------------------------------------------------------

## 11. Non-Functional Requirements

-   Responsive layout for desktop and mobile.
-   Clear loading, success, empty and error states.
-   Consistent JSON API contracts.
-   Explainable results with traceable evidence.
-   Stable operation when optional third-party services fail.
-   Maintainable modular codebase.
-   Reproducible setup across teammate Windows machines.
-   Automated tests for core analysis and API behaviour.
-   Accessible risk labels and readable contrast.

No unverified latency, accuracy or detection-rate targets are claimed in
this PRD. These should be set after baseline measurements.

------------------------------------------------------------------------

## 12. Testing and Acceptance Criteria

### 12.1 Core acceptance criteria

-   [ ] A user can submit a URL and receive a structured analysis
    response.
-   [ ] A user can submit message text and receive a structured analysis
    response.
-   [ ] URL analysis does not automatically open or crawl the
    destination.
-   [ ] Domain/URL indicators are returned as evidence rather than
    unexplained labels.
-   [ ] Optional VirusTotal failure does not crash local analysis.
-   [ ] A QR image can be decoded and its URL analysed without opening
    it.
-   [ ] A screenshot can be uploaded within the file limit and processed
    by OCR/basic similarity.
-   [ ] Brand similarity is presented as an indicator, not definitive
    proof.
-   [ ] The risk score is calculated independently of Gemini narrative
    generation.
-   [ ] Phishing DNA output refers only to evidence supplied to the
    explanation layer.
-   [ ] A deterministic report fallback is available if Gemini fails.
-   [ ] Guest users can scan without signing in.
-   [ ] Authenticated users can view and delete their saved history.
-   [ ] Users can download a PDF report.
-   [ ] The extension can submit a user-selected URL to the backend.
-   [ ] Automated tests cover core API routes, validation and failure
    paths.

### 12.2 Test types

-   Unit tests for URL/domain features, message preprocessing, risk
    rules and evidence correlation.
-   API tests using pytest and httpx.
-   Integration tests for MySQL persistence and optional service failure
    handling.
-   Frontend tests for scanner submission, loading, errors and results.
-   Manual browser-extension tests in Chrome and Edge.
-   Security tests for malicious input, oversized uploads, SSRF
    boundaries and prompt injection.

------------------------------------------------------------------------

## 13. Deployment and Environment

### 13.1 Development environment

-   Windows 10/11 development machines.
-   Python 3.13 (standard 64-bit build).
-   Node.js 22 LTS recommended for Vite 8 compatibility.
-   Git.
-   VS Code.
-   MySQL 8.4 LTS.

### 13.2 Proposed deployment

-   Frontend: Vercel.
-   Backend: Render or another Python ASGI-compatible host.
-   Database: separately hosted MySQL 8.4 instance if MySQL remains the
    selected database.

Confirm host/database compatibility, networking, environment variables,
TLS and backups before deployment. Do not assume a hosting provider's
default managed database is MySQL.

### 13.3 Environment variables

Example backend `.env` keys:

``` env
DATABASE_URL=mysql+pymysql://USER:PASSWORD@HOST:3306/phishguard_db
VIRUSTOTAL_API_KEY=your_virustotal_key
GEMINI_API_KEY=your_gemini_key
```

Use a separate frontend environment variable for the public API base
URL:

``` env
VITE_API_URL=http://127.0.0.1:8000
```

Only non-secret configuration belongs in frontend variables. Never place
private API keys in `VITE_` variables.

### 13.4 Team setup

-   Commit backend dependency pins and frontend `package-lock.json`.
-   Provide a reproducible PowerShell setup script.
-   Document required system installations and environment variables.
-   Do not commit `.venv`, `node_modules`, `.env`, credentials or large
    raw datasets.
-   Verify the project on the primary development machine before
    replicating setup on teammate machines.

------------------------------------------------------------------------

## 14. MVP Delivery Priorities

### Priority 1 --- Foundation

-   Repository structure and reproducible setup.
-   FastAPI health endpoint.
-   React application and API connectivity.
-   MySQL connection and migrations.
-   Shared request/response schemas.

### Priority 2 --- Core detection

-   Static URL feature extraction and baseline model.
-   Message TF-IDF + Logistic Regression baseline.
-   Deterministic risk engine and evidence format.
-   Initial URL and message scanner UI.

### Priority 3 --- Intelligence and reporting

-   Brand/domain database and impersonation indicators.
-   VirusTotal integration with graceful fallback.
-   Phishing DNA evidence aggregation.
-   Gemini explanation with evidence validation and deterministic
    fallback.

### Priority 4 --- Additional channels

-   QR image decoding and URL analysis.
-   Screenshot OCR and basic similarity.
-   PDF report export.
-   Scan history and dashboard.

### Priority 5 --- Extension and hardening

-   Chrome/Edge Manifest V3 extension with user-initiated scans.
-   Security and privacy checks.
-   Automated test coverage and demo rehearsal.

This is an implementation priority sequence, not a claim that every
feature has already been implemented.

------------------------------------------------------------------------

## 15. Risks and Mitigations

  -----------------------------------------------------------------------
  Risk                                Mitigation
  ----------------------------------- -----------------------------------
  False positives or false negatives  Evaluate precision/recall/F1;
                                      communicate uncertainty; combine
                                      independent evidence

  VirusTotal quota or availability    Optional integration, caching where
                                      appropriate, graceful fallback

  Gemini hallucination                Evidence-constrained prompts, claim
                                      validation, deterministic fallback

  SSRF from URL processing            Avoid direct fetching; enforce
                                      strict destination controls if
                                      fetching is later introduced

  Dataset quality or leakage          Track provenance, clean labels and
                                      maintain separate test data

  Visual similarity limitations       Present as supporting evidence
                                      only; avoid definitive claims

  Hackathon time constraints          Deliver URL/message analysis and
                                      Phishing DNA flow before secondary
                                      features

  Teammate environment drift          Pin dependencies, lock packages and
                                      maintain setup instructions
  -----------------------------------------------------------------------

------------------------------------------------------------------------

## 16. Success Criteria

The MVP is successful when a user can submit supported suspicious
content, receive an explainable result grounded in traceable evidence,
understand the limitations of the analysis and act on the
recommendations.

Demonstration success should be measured by: - Completion of the core
URL-to-Phishing-DNA workflow. - Completion of the
message-to-Phishing-DNA workflow. - Reliability of the API and frontend
integration. - Evidence traceability in generated reports. - Correct
handling of optional service failures. - Reproducible setup and a
successful end-to-end demo on a teammate machine.

Do not claim a specific detection accuracy or protection guarantee
without test results.

------------------------------------------------------------------------

## 17. Final Product Definition

**PhishGuard AI is an explainable, multi-channel phishing intelligence
and prevention platform. Its defining capability is Phishing DNA: the
correlation of URL, message, brand, QR and visual indicators into an
evidence-grounded explanation and actionable protective guidance.**

The MVP prioritises a dependable analysis pipeline, transparent
evidence, safe handling of untrusted inputs and a working end-to-end
demonstration over an unnecessarily complex infrastructure.
