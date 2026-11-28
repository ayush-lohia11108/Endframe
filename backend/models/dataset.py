"""Curated synthetic baseline dataset for TF-IDF + LogisticRegression message training.

All phishing samples are synthetic, non-live `.example` training illustrations kept
separate from the QA smoke-test dataset in PhishGuard_AI_QA_Test_Dataset_20_Examples.md
to prevent evaluation leakage.
"""

from __future__ import annotations

import csv
from pathlib import Path

DATASET_METADATA: dict[str, str] = {
    "name": "phishguard_synthetic_baseline_v1",
    "source": "Curated synthetic PhishGuard AI training messages (ENDFRAME)",
    "language": "en",
    "label_definitions": "phishing = social-engineering / credential / payment lure; legitimate = ordinary benign communication",
    "notes": "Synthetic MVP baseline dataset; does not include real user data or QA smoke-test items.",
}

# Balanced 100-message corpus (50 phishing, 50 legitimate), including URL-bearing
# legitimate messages and URL-free phishing messages so the classifier learns
# linguistic context rather than equating URL presence with phishing.
BASELINE_MESSAGES: tuple[tuple[str, str], ...] = (
    # --- Phishing (50) ---
    (
        "Immediate action required: your corporate email account will be suspended in 2 hours unless you verify your password at https://mail-verify-portal.example/login.",
        "phishing",
    ),
    (
        "Security alert: unusual sign-in detected from an unrecognized device. Confirm your identity and OTP immediately at https://auth-check-now.example/session.",
        "phishing",
    ),
    (
        "Final notice: your cloud storage subscription expires today. Update your billing card details now at https://storage-billing-update.example/pay.",
        "phishing",
    ),
    (
        "We noticed suspicious login attempts on your banking profile. Enter your passcode and security code to restore access: https://bank-restore-access.example/verify.",
        "phishing",
    ),
    (
        "Your payroll direct deposit is on hold. Submit your login credentials before 5 PM today at https://hr-payroll-portal.example/auth.",
        "phishing",
    ),
    (
        "Last warning: your tax refund of $642.10 expires tonight. Claim your refund by confirming your SSN and bank transfer details at https://refund-claim-center.example/tax.",
        "phishing",
    ),
    (
        "Parcel notice: a small customs handling fee is unpaid. Pay now via https://parcel-customs-clear.example/fee or your shipment will be returned.",
        "phishing",
    ),
    (
        "Hi, I am stuck in a client meeting and need you to purchase five Google Play gift cards urgently and email me the codes immediately.",
        "phishing",
    ),
    (
        "Your Microsoft 365 password expires today. Click here to keep your current password at https://m365-password-keep.example/reset.",
        "phishing",
    ),
    (
        "Urgent vendor request: please settle your overdue invoice immediately by completing a wire transfer to the updated bank account attached.",
        "phishing",
    ),
    (
        "Account restricted! Verify your account details within 24 hours to avoid permanent termination: https://account-unlock-service.example/confirm.",
        "phishing",
    ),
    (
        "Congratulations, you have won a $500 gift voucher! Claim your prize within 15 minutes at https://reward-winner-hub.example/claim.",
        "phishing",
    ),
    (
        "This is the fraud department. Please reply with your 6-digit verification code and PIN so we can cancel the unauthorized charge.",
        "phishing",
    ),
    (
        "Overdue balance notification: payment required immediately to prevent service disconnection. Visit www.utility-bill-resolve.example/pay now.",
        "phishing",
    ),
    (
        "IT Helpdesk alert: mandatory MFA re-enrollment required today. Enter your 2FA code and account password at https://sso-mfa-enroll.example/login.",
        "phishing",
    ),
    (
        "Your streaming account was locked due to a failed payment. Update payment info immediately at https://stream-billing-fix.example/card.",
        "phishing",
    ),
    (
        "CEO urgent favor: are you available to process a confidential ACH transfer right now? Reply immediately before noon.",
        "phishing",
    ),
    (
        "Delivery attempt failed because of an incorrect address and unpaid shipping fee. Confirm details at https://express-redelivery.example/track.",
        "phishing",
    ),
    (
        "Important security notice: your SSO session was flagged. Verify your identity within 30 minutes at https://corp-sso-check.example/verify.",
        "phishing",
    ),
    (
        "You have received a secure encrypted document. Sign in with your email password to view it: https://docshare-auth.example/open.",
        "phishing",
    ),
    (
        "Final warning before legal action: past due invoice #88412 requires immediate bank transfer settlement today.",
        "phishing",
    ),
    (
        "Bank alert: someone requested a wire transfer from your checking account. Reply with your one-time password to block it immediately.",
        "phishing",
    ),
    (
        "Your digital wallet has been temporarily disabled. Confirm your recovery phrase and PIN at https://wallet-restore-check.example/recover.",
        "phishing",
    ),
    (
        "HR Compliance: mandatory policy acknowledgment expiring soon. Log in using your work credentials at https://policy-portal-login.example/sign.",
        "phishing",
    ),
    (
        "Notice of prize award: a small processing fee is required to release your Sweepstakes payout. Send funds via gift card today.",
        "phishing",
    ),
    (
        "Suspicious sign-in from Moscow detected. If this was not you, reset your password now at https://security-reset-link.example/pw.",
        "phishing",
    ),
    (
        "Your domain registration is expiring today! Renew immediately at https://domain-renew-urgent.example/checkout to keep your website online.",
        "phishing",
    ),
    (
        "Please send your Steam card or iTunes card PIN numbers right away so I can finalize the client reimbursement.",
        "phishing",
    ),
    (
        "Account verification required: provide your social security number and date of birth within 12 hours to avoid suspension.",
        "phishing",
    ),
    (
        "Urgent payment reminder: your health insurance policy will be terminated unless you pay the overdue balance at https://insurance-pay-now.example/bill.",
        "phishing",
    ),
    (
        "Admin notice: mailbox quota exceeded 99%. Verify your login credentials at https://webmail-quota-fix.example/upgrade to continue receiving messages.",
        "phishing",
    ),
    (
        "We detected unusual activity on your credit card. Confirm your PIN and 3-digit security code by replying to this message now.",
        "phishing",
    ),
    (
        "Exclusive reward waiting for you! Click now to claim your cash prize before the link expires tonight: https://cash-bonus-offer.example/win.",
        "phishing",
    ),
    (
        "Your PayPal-linked profile is restricted. Confirm your account details at https://merchant-resolution.example/appeal within 48 hours.",
        "phishing",
    ),
    (
        "URGENT: unauthorized device added to your authenticator. Enter your current OTP code to remove it immediately at https://2fa-remove-device.example/otp.",
        "phishing",
    ),
    (
        "Supplier invoice update: please disregard previous banking instructions and send money via wire transfer to the new account today.",
        "phishing",
    ),
    (
        "Final notice from Toll Services: unpaid road toll fee of $4.85 is overdue. Settle your balance now at https://toll-fee-notice.example/pay.",
        "phishing",
    ),
    (
        "Security team warning: your VPN access will be revoked shortly unless you share your passcode for verification.",
        "phishing",
    ),
    (
        "Alert: your Apple-linked ID has been locked for security reasons. Verify your identity immediately at https://id-unlock-support.example/auth.",
        "phishing",
    ),
    (
        "You have an unclaimed rebate of $215.00 expiring soon. Submit your debit card and PIN at https://rebate-portal-claim.example/form.",
        "phishing",
    ),
    (
        "Urgent action needed: confirm your banking login details now so we can lift the temporary hold on your funds.",
        "phishing",
    ),
    (
        "Your package could not be delivered; a $2.99 redelivery service fee is required at https://courier-fee-portal.example/release.",
        "phishing",
    ),
    (
        "Compromised password alert: enter your old and new password immediately at https://passwd-update-alert.example/change.",
        "phishing",
    ),
    (
        "Last warning: your university student portal account will be disabled tonight. Verify your account at https://edu-portal-verify.example/sso.",
        "phishing",
    ),
    (
        "Please help me urgently—wire $1,200 to this temporary account right now and I will reimburse you tomorrow morning.",
        "phishing",
    ),
    (
        "Crypto exchange alert: withdrawal pending. Provide your MFA code and password immediately to cancel the transfer.",
        "phishing",
    ),
    (
        "Your tax filing shows a past due balance. Avoid penalties by making an instant payment via gift cards within 3 hours.",
        "phishing",
    ),
    (
        "Identity verification failure: your online banking access is disabled. Restore it now at https://online-bank-unlock.example/login.",
        "phishing",
    ),
    (
        "Critical mailbox alert: 4 incoming messages are blocked. Release them by entering your password at https://quarantine-release.example/mail.",
        "phishing",
    ),
    (
        "You were selected for a loyalty bonus! Claim your reward now and pay the small handling fee at https://loyalty-bonus-claim.example/go.",
        "phishing",
    ),
    # --- Legitimate (50) ---
    (
        "Hey team, are we still meeting at 3:00 PM for sprint planning in Room B?",
        "legitimate",
    ),
    (
        "Thanks for sending over the Q4 design notes—everything looks clear and well structured.",
        "legitimate",
    ),
    (
        "Here is the link to the official Python documentation we discussed earlier: https://docs.python.org/3/library/re.html.",
        "legitimate",
    ),
    (
        "Let's grab coffee after tomorrow's standup and review the API schema changes.",
        "legitimate",
    ),
    (
        "Reminder: our monthly all-hands starts at 11:00 AM on Thursday. Calendar invite is on the company calendar.",
        "legitimate",
    ),
    (
        "I pushed the bug fix to the feature branch. You can inspect the diff on GitHub at https://github.com/example/repo/pull/42.",
        "legitimate",
    ),
    (
        "Your appointment with Dr. Mehta is confirmed for Tuesday at 10:30 AM. Please arrive 10 minutes early.",
        "legitimate",
    ),
    (
        "Could you share the slide deck from yesterday's architecture review when you have a moment?",
        "legitimate",
    ),
    (
        "Happy birthday! Hope you have a wonderful weekend celebrating with family and friends.",
        "legitimate",
    ),
    (
        "The release checklist and deployment runbook are available in our internal wiki at https://wiki.company.example/deployments.",
        "legitimate",
    ),
    (
        "Lunch is in the breakroom at 12:30 PM today—let me know if you have any dietary preferences.",
        "legitimate",
    ),
    (
        "Your monthly mobile statement is ready. You can view it anytime by signing in through our official mobile app.",
        "legitimate",
    ),
    (
        "Just checking in on the grocery list: do we need more coffee beans and oat milk for the week?",
        "legitimate",
    ),
    (
        "Thank you for submitting your conference talk proposal. Our program committee will share decisions by next month.",
        "legitimate",
    ),
    (
        "We updated the onboarding guide for new engineers—take a look at https://handbook.company.example/onboarding when free.",
        "legitimate",
    ),
    (
        "Flight reminder: check-in opens 24 hours before departure through the airline's official website or mobile app.",
        "legitimate",
    ),
    (
        "Great job on the customer demo today! The latency numbers looked solid across every endpoint.",
        "legitimate",
    ),
    (
        "Please remember to submit your timesheet before Friday afternoon so payroll can run on schedule.",
        "legitimate",
    ),
    (
        "I attached the revised project timeline PDF in our shared Drive folder under Q2 Planning.",
        "legitimate",
    ),
    (
        "Your prescription is ready for pickup at the neighborhood pharmacy during regular business hours.",
        "legitimate",
    ),
    (
        "Welcome to the study group! We meet every Wednesday evening at 6:00 PM in the campus library.",
        "legitimate",
    ),
    (
        "The CI pipeline passed on commit a1b2c3d. Coverage report is archived in the build dashboard.",
        "legitimate",
    ),
    (
        "Sorry I missed your call—I was commuting home. Free to chat around 7:30 PM?",
        "legitimate",
    ),
    (
        "Your package was delivered to the front porch at 2:14 PM. Thank you for shopping with us.",
        "legitimate",
    ),
    (
        "FYI: scheduled database maintenance will run Sunday from 2:00 AM to 3:00 AM UTC with brief read-only mode.",
        "legitimate",
    ),
    (
        "Here are the meeting minutes from Monday's sync, including action items for backend and frontend.",
        "legitimate",
    ),
    (
        "Can you review my pull request for the input validation helper before we merge to main?",
        "legitimate",
    ),
    (
        "Registration confirmed for the Saturday 5K community run. Packet pickup starts at 7:00 AM at the park.",
        "legitimate",
    ),
    (
        "The weather forecast calls for rain this afternoon, so let's move the team picnic indoors.",
        "legitimate",
    ),
    (
        "For reference, the OpenAPI specification is served locally at http://localhost:8000/docs during development.",
        "legitimate",
    ),
    (
        "Thanks for helping debug that CSS grid issue earlier—switching to flex-wrap fixed the mobile layout.",
        "legitimate",
    ),
    (
        "Your gym membership has been renewed automatically for another month. No action is needed on your part.",
        "legitimate",
    ),
    (
        "I am running about 10 minutes late because of traffic on Main Street; feel free to start without me.",
        "legitimate",
    ),
    (
        "Quarterly security training is open in the learning portal. Complete the module by the end of the month.",
        "legitimate",
    ),
    (
        "We published the updated release notes at https://blog.framework.example/v2-release if you want to read the changelog.",
        "legitimate",
    ),
    (
        "Please find attached the agenda for tomorrow's product retrospective and our sprint velocity chart.",
        "legitimate",
    ),
    (
        "Thank you for donating to the local food bank. Your annual tax receipt has been mailed to your home address.",
        "legitimate",
    ),
    (
        "Hey, did you get a chance to try that new ramen place near the office yesterday?",
        "legitimate",
    ),
    (
        "Notice: building elevators on the east wing will be inspected on Wednesday morning; please use the west stairs.",
        "legitimate",
    ),
    (
        "Your support ticket #4092 has been marked resolved. Reply if you still experience any display issues.",
        "legitimate",
    ),
    (
        "Let's sync on the test fixtures tomorrow morning so both modules use consistent sample payloads.",
        "legitimate",
    ),
    (
        "The museum exhibition runs through August. Tickets can be reserved directly at the museum box office.",
        "legitimate",
    ),
    (
        "I shared read-only access to the analytics spreadsheet so you can pull the baseline numbers.",
        "legitimate",
    ),
    (
        "Good morning! Just a heads-up that I will be working remotely this Friday.",
        "legitimate",
    ),
    (
        "Your utility meter reading was recorded on the 15th. Your next regular bill will generate on the 1st.",
        "legitimate",
    ),
    (
        "Take a look at https://scikit-learn.org/stable/modules/feature_extraction.html for TfidfVectorizer parameter examples.",
        "legitimate",
    ),
    (
        "Dinner is at 7:00 PM at the Italian place on 4th Avenue—let me know if you need a ride.",
        "legitimate",
    ),
    (
        "We appreciate your feedback on the beta dashboard. Our design team is reviewing all accessibility notes.",
        "legitimate",
    ),
    (
        "Reminder: back up your local feature branches before the repository cleanup this weekend.",
        "legitimate",
    ),
    (
        "Your library hold for Clean Architecture is ready on the pickup shelf through Saturday.",
        "legitimate",
    ),
)


def load_training_dataset(csv_path: str | Path | None = None) -> tuple[list[str], list[str]]:
    """Load labeled (texts, labels) from a CSV file or the curated baseline corpus."""
    if csv_path is None:
        texts = [text for text, _ in BASELINE_MESSAGES]
        labels = [label for _, label in BASELINE_MESSAGES]
        return texts, labels

    path = Path(csv_path)
    texts: list[str] = []
    labels: list[str] = []
    with path.open("r", encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        if not reader.fieldnames or "text" not in reader.fieldnames or "label" not in reader.fieldnames:
            raise ValueError("CSV dataset must contain 'text' and 'label' columns.")
        for row in reader:
            text = (row.get("text") or "").strip()
            label = (row.get("label") or "").strip().lower()
            if text and label in {"phishing", "legitimate"}:
                texts.append(text)
                labels.append(label)

    if len(texts) < 10 or len(set(labels)) < 2:
        raise ValueError("Dataset must contain at least 10 rows and both 'phishing' and 'legitimate' labels.")
    return texts, labels
