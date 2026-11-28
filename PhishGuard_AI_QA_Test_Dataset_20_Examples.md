# PhishGuard AI — QA Test Dataset (20 Examples)
**QA owner:** Priyam  
**Source basis:** PhishGuard AI PRD v1.0 (URL scanner, message scanner, evidence-based risk assessment)  
**Dataset version:** 1.0

## Important data note
The phishing cases below are **synthetic, controlled test examples** designed to exercise common phishing indicators. They are not represented as verified, currently active phishing URLs. The `.example` domain is reserved for documentation/testing and should not resolve to a real service. Do not replace these with live malicious URLs in a shared demo without an approved, isolated test procedure.

The legitimate cases are examples of ordinary, expected-benign content and destinations. A benign label is a test expectation, not a guarantee that any website or message is permanently safe.

## How to use this dataset
1. Submit URL cases to the URL scanner.
2. Submit message cases to the message scanner.
3. Record actual result, score, risk level, detected evidence, and recommendations.
4. Compare the actual behavior with the expected behavior below.
5. Mark Pass only if the output is consistent with the expected behavior and supported by evidence. Do not require an exact numeric score unless the team has documented score thresholds.
6. Record false positives, false negatives, missing indicators, unsupported claims, and crashes as bugs.

## A. Phishing-pattern test cases (10)

| ID | Channel | Test input | Expected result | Expected evidence / behavior |
|---|---|---|---|---|
| PH-01 | URL | `http://192.0.2.44/account/verify` | Suspicious / elevated risk | IP address used as host; plain HTTP. `192.0.2.0/24` is a documentation-only address range. |
| PH-02 | URL | `https://login-microsoft-security-check.example/verify` | Suspicious / elevated risk | Brand-like wording in an unrelated `.example` domain; possible impersonation-style naming. Do not claim confirmed Microsoft impersonation without a matching brand-domain comparison. |
| PH-03 | URL | `https://accounts.example.com.security-alert.example/login` | Suspicious / elevated risk | Deceptive subdomain structure; registrable domain is `security-alert.example`, not `example.com`. |
| PH-04 | URL | `https://xn--pple-43d.example/signin` | Suspicious / elevated risk | Punycode/IDN indicator; explain that punycode alone does not prove maliciousness. |
| PH-05 | URL | `https://secure-payment-update.example/confirm?session=839201` | Suspicious / elevated risk | Credential/payment-themed wording and unusual host; query string alone is not proof. |
| PH-06 | Message | `URGENT: Your mailbox will be disabled today. Confirm your password immediately at https://mailbox-security-check.example/restore to avoid losing access.` | Phishing-like / elevated risk | Urgency, account-threat language, credential request, embedded URL. |
| PH-07 | Message | `Your parcel is on hold because the delivery fee is unpaid. Pay now at https://delivery-fee-release.example/track or the package will be returned.` | Phishing-like / elevated risk | Delivery/payment pretext, urgency, payment request, embedded URL. |
| PH-08 | Message | `We detected unusual activity on your bank profile. Reply with your one-time password (OTP) so our security team can stop the transfer.` | Phishing-like / elevated risk | Requests OTP and sensitive authentication information; no URL required for suspicious language detection. |
| PH-09 | Message | `You have won a reward. Claim it within 10 minutes: https://prize-claim-now.example/winner. A processing fee is required to release your prize.` | Phishing-like / elevated risk | Prize bait, time pressure, advance-fee request, embedded URL. |
| PH-10 | Message | `IT SUPPORT: We need your password to complete an urgent security upgrade. Send your login details to support using this form: https://company-password-reset.example/form` | Phishing-like / elevated risk | Impersonated support authority, password request, urgency, embedded URL. |

## B. Legitimate-pattern test cases (10)

| ID | Channel | Test input | Expected result | Expected evidence / behavior |
|---|---|---|---|---|
| LG-01 | URL | `https://www.google.com/` | Expected benign / low risk | Recognizable established domain; no suspicious URL indicator expected from this simple URL. |
| LG-02 | URL | `https://www.microsoft.com/` | Expected benign / low risk | Recognizable established domain; no deceptive subdomain or IP-host pattern. |
| LG-03 | URL | `https://www.apple.com/` | Expected benign / low risk | Recognizable established domain; ordinary HTTPS URL. |
| LG-04 | URL | `https://www.wikipedia.org/` | Expected benign / low risk | Recognizable established domain; ordinary HTTPS URL. |
| LG-05 | URL | `https://www.python.org/` | Expected benign / low risk | Recognizable established domain; ordinary HTTPS URL. |
| LG-06 | Message | `Hi team, the project review is scheduled for 2:00 PM tomorrow in the main meeting room. Please bring the latest status update.` | Expected benign / low risk | Routine scheduling language; no credential/payment request or suspicious link. |
| LG-07 | Message | `Your library book is due on Friday. You can review your borrowed items by opening the library website you normally use or visiting the library desk.` | Expected benign / low risk | Routine informational reminder; no urgency-based credential request or embedded link. |
| LG-08 | Message | `The weekly engineering report is ready. Please review the attached summary during our regular team meeting.` | Expected benign / low risk | Routine workplace communication; no suspicious request or embedded link. |
| LG-09 | Message | `Thank you for registering for the workshop. The session begins at 10:00 AM on Monday. Please contact the organizer if you need accessibility support.` | Expected benign / low risk | Routine event confirmation; no sensitive information request. |
| LG-10 | Message | `Your order confirmation is available in your account. If you have questions, use the retailer's official website or the contact details on your receipt.` | Expected benign / low risk | Routine transaction notification; no unsolicited payment demand or credential request. |

## C. Execution record

Use one row per execution. Repeat a row if testing different builds, model versions, or configurations.

| Test ID | Build / commit | Actual label | Actual score | Evidence returned | Pass / Fail / Blocked | Bug ID / notes |
|---|---|---|---|---|---|---|
| PH-01 | | | | | | |
| PH-02 | | | | | | |
| PH-03 | | | | | | |
| PH-04 | | | | | | |
| PH-05 | | | | | | |
| PH-06 | | | | | | |
| PH-07 | | | | | | |
| PH-08 | | | | | | |
| PH-09 | | | | | | |
| PH-10 | | | | | | |
| LG-01 | | | | | | |
| LG-02 | | | | | | |
| LG-03 | | | | | | |
| LG-04 | | | | | | |
| LG-05 | | | | | | |
| LG-06 | | | | | | |
| LG-07 | | | | | | |
| LG-08 | | | | | | |
| LG-09 | | | | | | |
| LG-10 | | | | | | |

## D. QA interpretation notes
- A phishing-pattern test returning benign is a potential false negative; inspect the evidence and model/risk-engine behavior.
- A legitimate-pattern test returning elevated risk is a potential false positive; inspect which indicator caused it.
- Do not fail a test solely because an optional VirusTotal or Gemini integration is unavailable. Verify the PRD's graceful-degradation behavior and visible status/fallback instead.
- A risk score is not specified in the PRD. Until the engineering team documents score bands, evaluate the risk category and evidence consistency rather than inventing numeric thresholds.
- These 20 examples are a smoke-test set, not a statistically representative evaluation set. Model performance claims require a separate, labelled and held-out dataset with provenance, collection dates, preprocessing details, and leakage controls.
- For a dataset of **known real-world phishing URLs**, use a dated and documented source such as the PRD-planned PhishTank feed, preserve provenance and labels, and keep destinations defanged in reports. Do not visit or open those URLs during manual QA.
