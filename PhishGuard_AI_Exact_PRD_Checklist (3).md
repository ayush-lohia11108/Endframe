# PhishGuard AI — Exact PRD Requirements Checklist

**Source:** PhishGuard AI Product Requirements Document (PRD) v1.0  
**Team:** ENDFRAME  
**Scope:** Finalised MVP scope  
**QA owner:** Priyam

**Use:** Check an item only after verifying it against the PRD. Record status as `Not tested`, `Pass`, `Fail`, `Blocked`, or `Out of scope`. Wording follows the PRD; no new product requirements or assumed score thresholds have been added.

---

## 1. MVP goals

- [ ] Accept suspicious URLs and message text for analysis.
- [ ] Analyse QR codes without opening their decoded destinations.
- [ ] Analyse manually uploaded screenshots using OCR and basic image similarity.
- [ ] Identify possible brand impersonation using a curated brand/domain database and domain similarity checks.
- [ ] Produce a transparent risk assessment supported by recorded evidence.
- [ ] Use an LLM to explain evidence, not to decide whether an item is malicious.
- [ ] Present clear recommended actions.
- [ ] Support guest scans and optional authenticated scan history.
- [ ] Provide a Chrome/Edge browser extension for user-initiated checks.

## FR-01: Home and application entry

- [ ] Provide a responsive home page explaining the product and its capabilities.
- [ ] Provide a clear entry point to the scanner/dashboard.
- [ ] Explain that results are indicators and not a guarantee of safety.

## FR-02: URL scanner

- [ ] Accept a URL as text.
- [ ] Validate and normalize input safely.
- [ ] Perform static URL and domain analysis; do not automatically open or crawl the submitted destination.
- [ ] Extract indicators including domain structure, Shannon entropy, punycode/IDN, possible homograph patterns, IP-host usage and suspicious TLD indicators.
- [ ] Use optional VirusTotal URL reputation lookup when configured.
- [ ] Return a structured result containing risk level, score, evidence and recommendations.

## FR-03: Message scanner

- [ ] Accept pasted message text and `.txt` uploads.
- [ ] Apply a baseline text classifier using TF-IDF and Logistic Regression.
- [ ] Inspect links and suspicious patterns contained in the text.
- [ ] Return structured evidence and a risk assessment.
- [ ] `.eml` and PDF parsing are out of scope for the MVP.

## FR-04: Brand impersonation analysis

- [ ] Maintain a curated brand database and associated legitimate domains/assets.
- [ ] Compare the submitted domain with known brand domains using domain similarity.
- [ ] Consider IDN/punycode and homograph indicators.
- [ ] Where screenshot analysis is supplied, compare extracted brand text and basic visual similarity against available brand assets.
- [ ] Treat similarity as an indicator, not proof of impersonation.

## FR-05: QR-code scanner

- [ ] Accept PNG/JPG image uploads.
- [ ] Decode QR payloads using OpenCV `QRCodeDetector`.
- [ ] Identify whether the payload contains a URL or another payload type.
- [ ] If a URL is decoded, pass it through URL analysis.
- [ ] Never automatically open the decoded destination.

## FR-06: Screenshot / visual analysis

- [ ] Accept manually uploaded PNG/JPG screenshots.
- [ ] Apply OCR using Tesseract.
- [ ] Use basic image similarity techniques with OpenCV, Pillow and ImageHash where appropriate.
- [ ] Compare visible text and visual indicators with curated brand references.
- [ ] Do not claim that this is a custom vision model or definitive visual verification.

## FR-07: Risk engine

- [ ] Calculate risk using deterministic, explainable rules and evidence.
- [ ] Use ML predictions as supporting signals, not as the sole decision-maker.
- [ ] Keep the risk calculation separate from LLM-generated narrative.
- [ ] Record the evidence that contributed to the result.
- [ ] Avoid unsupported certainty; communicate uncertainty and limitations.

## FR-08: Phishing DNA report

- [ ] Overall risk score and severity.
- [ ] Threat classification, where supported by evidence.
- [ ] Detected indicators and their explanations.
- [ ] Possible impersonated brand, when supported.
- [ ] Evidence-to-risk reasoning.
- [ ] Likely attack strategy, clearly labelled as an inference.
- [ ] Recommended protective actions.
- [ ] Limitations and uncertainty.
- [ ] Gemini may generate the natural-language explanation from supplied evidence.
- [ ] The LLM must not invent findings, override the deterministic risk engine or independently declare an item malicious.
- [ ] Validate generated claims against evidence identifiers.
- [ ] Provide a deterministic fallback if the LLM is unavailable.

## FR-09: Scan history and reports

- [ ] Allow guest users to scan without creating an account.
- [ ] Guest scan data should be temporary.
- [ ] Support optional Google OAuth for account-based history.
- [ ] Store registered users' scan metadata and reports in MySQL.
- [ ] Allow users to delete saved history.
- [ ] Allow PDF report download.
- [ ] Do not create public share links.

## FR-10: Dashboard

- [ ] Display total scans.
- [ ] Display threats detected.
- [ ] Display risk-level distribution.
- [ ] Display recent scan activity.
- [ ] Dashboard figures must be derived from the user's available scan records.

## FR-11: Browser extension

- [ ] Support Chrome and Microsoft Edge using Manifest V3.
- [ ] Use TypeScript with React/Vite for the extension UI where appropriate.
- [ ] Reuse the existing FastAPI backend.
- [ ] MVP interaction: user-initiated URL check, including a manual or right-click/click-to-scan action.
- [ ] Automatic navigation protection may be considered after testing; it is not an MVP acceptance requirement.

## FR-12: API

- [ ] `GET /api/health`
- [ ] `POST /api/analyze/url`
- [ ] `POST /api/analyze/message`
- [ ] `GET /api/history`
- [ ] Add corresponding QR and screenshot analysis routes when those modules are implemented.
- [ ] Use JSON request/response contracts and consistent error responses.

## 3. User experience and interface requirements

- [ ] Home / landing page.
- [ ] Scanner entry area.
- [ ] URL and message scanner.
- [ ] QR scanner.
- [ ] Screenshot analyzer.
- [ ] Results and Phishing DNA breakdown.
- [ ] Scan history drawer/page.
- [ ] Dashboard.
- [ ] Account sign-in and account history controls.
- [ ] Results distinguish overall severity and score; evidence actually detected; explanations and inferences; external reputation lookup status, including unavailable or rate-limited status; recommended next steps; and analysis limitations.
- [ ] Do not use colour alone to communicate risk; include text labels and accessible contrast.
- [ ] Images: PNG/JPG, maximum 5 MB.
- [ ] Text files: TXT, maximum 1 MB.
- [ ] Validate file type and content on the server; do not trust filename extensions alone.
- [ ] English-only MVP.

## 4. Architecture principles

- [ ] Use a modular monolithic FastAPI backend.
- [ ] Keep analysis modules separated by responsibility.
- [ ] Communicate between frontend and backend through REST APIs.
- [ ] Use Pydantic models for request and response validation.
- [ ] Use deterministic risk logic and evidence records as the source of truth.
- [ ] Keep external API integrations optional and resilient.
- [ ] Start with synchronous processing; add background jobs only if measured workload requires them.

## 5. Data and model strategy

- [ ] Evaluate baseline Random Forest and Logistic Regression models for URL analysis.
- [ ] Select based on validation results rather than assumption.
- [ ] Use engineered URL/domain features alongside deterministic indicators.
- [ ] Use TF-IDF features with a Logistic Regression baseline for message analysis.
- [ ] Consider PhishTank.
- [ ] Consider URLhaus, with malware and phishing labels kept distinct.
- [ ] Consider supplementary UCI/Kaggle datasets where licensing and quality are suitable.
- [ ] Consider curated ENDFRAME brand-impersonation examples.
- [ ] Document dataset provenance, labels, collection dates and preprocessing.
- [ ] Avoid data leakage between training and test sets.
- [ ] Evaluate with precision, recall, F1 score, confusion matrix and false-positive rate.
- [ ] Use a separate test set.
- [ ] Do not present accuracy as the only performance measure or make unsupported performance claims.

## 6. Security, privacy and reliability

- [ ] No automatic URL opening: Submitted URLs and QR destinations must not be opened automatically.
- [ ] SSRF protection: Do not fetch arbitrary user-supplied URLs from the backend without strict network, redirect, DNS and destination controls. Prefer reputation APIs for external checks.
- [ ] Input validation: Validate URLs, text, request sizes and uploaded file contents.
- [ ] File safety: Enforce upload limits and verify actual file formats.
- [ ] Secrets: Store API keys and database credentials in backend environment variables; never commit `.env` files or expose secrets in frontend bundles.
- [ ] CORS: Allow only the required frontend origins in deployed environments.
- [ ] Rate limiting: Protect public scan endpoints and external API quotas.
- [ ] LLM safety: Treat submitted messages, page text and OCR output as untrusted data. Resist prompt injection and constrain the model to supplied evidence.
- [ ] Report validation: Check generated claims against evidence before displaying them.
- [ ] Privacy: Minimise stored content, explain retention, and support deletion of saved history.
- [ ] Graceful degradation: If VirusTotal or Gemini is unavailable or rate-limited, continue with local analysis and clearly report the missing integration result.
- [ ] Logging: Avoid logging API keys, credentials or unnecessary raw user-submitted content.

## 7. Non-functional requirements

- [ ] Responsive layout for desktop and mobile.
- [ ] Clear loading, success, empty and error states.
- [ ] Consistent JSON API contracts.
- [ ] Explainable results with traceable evidence.
- [ ] Stable operation when optional third-party services fail.
- [ ] Maintainable modular codebase.
- [ ] Reproducible setup across teammate Windows machines.
- [ ] Automated tests for core analysis and API behaviour.
- [ ] Accessible risk labels and readable contrast.

## 8.1 Core acceptance criteria

- [ ] A user can submit a URL and receive a structured analysis response.
- [ ] A user can submit message text and receive a structured analysis response.
- [ ] URL analysis does not automatically open or crawl the destination.
- [ ] Domain/URL indicators are returned as evidence rather than unexplained labels.
- [ ] Optional VirusTotal failure does not crash local analysis.
- [ ] A QR image can be decoded and its URL analysed without opening it.
- [ ] A screenshot can be uploaded within the file limit and processed by OCR/basic similarity.
- [ ] Brand similarity is presented as an indicator, not definitive proof.
- [ ] The risk score is calculated independently of Gemini narrative generation.
- [ ] Phishing DNA output refers only to evidence supplied to the explanation layer.
- [ ] A deterministic report fallback is available if Gemini fails.
- [ ] Guest users can scan without signing in.
- [ ] Authenticated users can view and delete their saved history.
- [ ] Users can download a PDF report.
- [ ] The extension can submit a user-selected URL to the backend.
- [ ] Automated tests cover core API routes, validation and failure paths.

## 8.2 Test types specified in the PRD

- [ ] Unit tests for URL/domain features, message preprocessing, risk rules and evidence correlation.
- [ ] API tests using pytest and httpx.
- [ ] Integration tests for MySQL persistence and optional service failure handling.
- [ ] Frontend tests for scanner submission, loading, errors and results.
- [ ] Manual browser-extension tests in Chrome and Edge.
- [ ] Security tests for malicious input, oversized uploads, SSRF boundaries and prompt injection.

## 9. PRD non-goals — out of scope for MVP

Do not mark these as failed MVP requirements:

- [ ] Automatically browsing, crawling or opening submitted URLs.
- [ ] Automatically capturing screenshots of websites.
- [ ] A custom-trained visual phishing model.
- [ ] Automatic browser navigation blocking as a launch requirement.
- [ ] Parsing `.eml` or PDF message files.
- [ ] Non-English analysis.
- [ ] A separate public-facing admin panel.
- [ ] Microservices, Redis, vector databases or a distributed processing architecture.

## 10. QA sign-off record

| Field | Record |
|---|---|
| QA owner | Priyam |
| PRD version | 1.0 |
| Build / commit tested | |
| Test date | |
| Requirements passed | |
| Requirements failed | |
| Requirements blocked | |
| Open critical/high bugs | |
| QA recommendation | Not assessed |

**QA rule:** Do not mark a feature complete merely because the code runs. Verify its expected behavior against the PRD and retain test evidence.