"""Lightweight offline trainer for TF-IDF + LogisticRegression message classifier.

Strictly separates train and test splits before fitting TF-IDF to prevent data
leakage, saves the fitted Pipeline via joblib, and logs Precision, Recall, F1,
accuracy, confusion matrix, and false-positive rate into `model_metadata`.
"""

from __future__ import annotations

import hashlib
import json
import logging
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

import joblib
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.db.base import get_engine
from app.db.models import ModelMetadata

logger = logging.getLogger(__name__)

MODEL_NAME = "message_tfidf_logreg"
MODEL_VERSION = "tfidf-logreg-v1"
DEFAULT_ARTIFACT_PATH = (
    Path(__file__).resolve().parents[1] / "models" / "artifacts" / "tfidf_logreg_v1.joblib"
)

# Balanced, leakage-free seed dataset covering global and Indian phishing/legitimate patterns.
TRAINING_CORPUS: tuple[tuple[str, str], ...] = (
    # Phishing samples (30)
    ("URGENT: Your SBI account has been suspended. Verify your OTP immediately at http://sbi-kyc-update.xyz/login", "phishing"),
    ("HDFC Bank Alert: Your netbanking access is restricted. Enter your password and PIN within 2 hours at https://hdfc-verify.tk", "phishing"),
    ("PayPal Security Alert: Unusual sign-in detected. Confirm your account details now at https://paypal-secure-check.xyz/auth", "phishing"),
    ("Final notice: Your Microsoft 365 password expires today. Reset password immediately at https://login-m365-auth.com", "phishing"),
    ("Apple ID locked due to suspicious activity. Verify your identity at https://xn--80ak6aa92e.com/unlock", "phishing"),
    ("ICICI Bank: Your KYC is pending. Update PAN card and OTP within 24 hours or account will be blocked https://icici-kyc.top", "phishing"),
    ("Overdue invoice #8821: Send wire transfer today to avoid service termination http://billing-portal-pay.xyz", "phishing"),
    ("India Post: Your parcel is held at customs. Pay Rs 49 fee immediately at https://indiapost-track.icu/pay", "phishing"),
    ("Congratulations! You have won a cashback reward. Claim your prize by entering your UPI PIN at https://upi-reward.click", "phishing"),
    ("Netflix billing failed: Update your credit card and CVV immediately to restore access https://netflix-billing-fix.xyz", "phishing"),
    ("Axis Bank Security Alert: Unauthorized login attempt. Confirm your verification code now at https://axis-auth.link", "phishing"),
    ("Income Tax Refund approved: Verify your bank account and password to claim refund at https://incometax-refund-in.xyz", "phishing"),
    ("Paytm KYC expired! Click https://paytm-kyc-help.cam and enter your passcode immediately.", "phishing"),
    ("DHL Delivery Notice: Address incomplete, pay redelivery fee via https://dhl-express-parcel.sbs/track", "phishing"),
    ("Amazon Prime membership suspended. Confirm payment required today at https://amazon-prime-renew.xyz", "phishing"),
    ("Urgent action required: Your Google Workspace storage is full and account will be terminated. Sign in at https://gsuite-verify.rest", "phishing"),
    ("Coinbase Security: Unusual login from unknown device. Enter 2FA code at https://coinbase-wallet-check.xyz", "phishing"),
    ("DocuSign: Please review and sign overdue wire transfer authorization at https://docusign-view-doc.top", "phishing"),
    ("HR Urgent: Purchase gift cards for client appreciation and reply with codes immediately.", "phishing"),
    ("Last warning: Settle your balance via bank transfer within 1 hour or legal action will follow.", "phishing"),
    ("Your PhonePe wallet is temporarily locked. Enter OTP to reactivate at https://phonepe-support.xyz", "phishing"),
    ("NPCI BHIM UPI Alert: Collect request pending, enter your security code to cancel at https://bhim-upi-cancel.icu", "phishing"),
    ("GitHub Security: Personal access token compromised. Verify your login credentials at https://github-auth-check.xyz", "phishing"),
    ("FedEx: Package delivery failed. Confirm your identity and card details at https://fedex-redelivery.work", "phishing"),
    ("Kotak Mahindra Bank: Update your Aadhaar and PIN immediately at https://kotak-kyc-online.xyz", "phishing"),
    ("Your Stripe payout is on hold. Provide login credentials and verification code at https://stripe-verify-payout.com", "phishing"),
    ("Zoom Account Notice: Your account will be disabled tonight unless you confirm your password at https://zoom-sso-login.xyz", "phishing"),
    ("LinkedIn: Someone viewed your profile and sent an encrypted message. Enter your password at https://linkedin-msg-view.top", "phishing"),
    ("Final warning: Your utility bill is past due. Send payment via gift card or wire transfer now.", "phishing"),
    ("Meta Security: Your Instagram account will be deleted in 12 hours. Appeal and enter OTP at https://meta-appeal-form.xyz", "phishing"),
    # Legitimate samples (30)
    ("Hi team, reminder that our weekly architecture sync starts at 3:00 PM in Conference Room B.", "legitimate"),
    ("Thanks for sending over the Q4 budget spreadsheet. I added my comments on the summary tab.", "legitimate"),
    ("Your order #402-99182 has shipped and is scheduled to arrive on Thursday via standard delivery.", "legitimate"),
    ("Hey Alex, are we still on for coffee after the morning standup?", "legitimate"),
    ("Please find attached the minutes from yesterday's sprint retrospective.", "legitimate"),
    ("Your monthly bank statement for October is now available in your official banking app.", "legitimate"),
    ("Reminder: Dentist appointment scheduled for Friday at 10:30 AM. Call the clinic if you need to reschedule.", "legitimate"),
    ("Pull request #142 was merged into main after passing all unit tests.", "legitimate"),
    ("Thank you for attending the Python meetup! Slides are posted on our community page.", "legitimate"),
    ("Flight confirmation: Your boarding pass will be available 24 hours before departure.", "legitimate"),
    ("Hi Priya, could you review the API schema changes before end of day?", "legitimate"),
    ("Your library book 'Designing Data-Intensive Applications' is due next Tuesday.", "legitimate"),
    ("Receipt for your grocery purchase of Rs 640 at FreshMart. Thank you for shopping with us.", "legitimate"),
    ("Welcome to the team! Let me know when your laptop setup is complete.", "legitimate"),
    ("Conference schedule update: The keynote moved to Auditorium 2 at 9:15 AM.", "legitimate"),
    ("Just checking in on the deployment checklist for Friday's release window.", "legitimate"),
    ("Happy birthday! Wishing you a wonderful year ahead.", "legitimate"),
    ("Your cab has arrived at the pickup point. Driver name: Ramesh.", "legitimate"),
    ("Lunch menu for today includes vegetable biryani, dal tadka, and fresh fruit.", "legitimate"),
    ("We have updated our privacy policy; no action is required from you.", "legitimate"),
    ("Meeting notes: Agreed to split the backend and extension tasks across two sprints.", "legitimate"),
    ("Your electricity bill payment of Rs 1,850 was received. Reference number: TXN99812.", "legitimate"),
    ("Can you share the link to the internal Figma mockups when you get a chance?", "legitimate"),
    ("Weather forecast for tomorrow: sunny with a high of 28C.", "legitimate"),
    ("Great job on the demo today! The client was very happy with the progress.", "legitimate"),
    ("Train ticket booked: Shatabdi Express departing 06:00 AM, Coach C4, Seat 18.", "legitimate"),
    ("Please remember to submit your timesheet before Friday 5 PM.", "legitimate"),
    ("Your parcel was delivered to the front reception desk at 2:15 PM.", "legitimate"),
    ("Let's catch up tomorrow morning to finalize the test plan.", "legitimate"),
    ("Thank you for subscribing to our monthly engineering newsletter.", "legitimate"),
)


@dataclass(frozen=True)
class TrainingResult:
    """Summary of offline training, held-out evaluation metrics, and artifact hash."""

    model_name: str
    model_version: str
    artifact_path: str
    artifact_hash: str
    training_samples: int
    test_samples: int
    accuracy: float
    precision: float
    recall: float
    f1: float
    false_positive_rate: float
    confusion_matrix: list[list[int]]
    logged_to_db: bool


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def log_model_metadata(
    result: TrainingResult,
    *,
    session: Session | None = None,
) -> bool:
    """Persist evaluation metrics and artifact metadata to `model_metadata`."""
    owns_session = session is None
    if owns_session:
        try:
            session = Session(bind=get_engine())
        except SQLAlchemyError as exc:
            logger.warning("Could not initialize DB session for model_metadata: %s", exc)
            return False

    assert session is not None
    notes_payload = json.dumps(
        {
            "confusion_matrix_labels": ["legitimate", "phishing"],
            "confusion_matrix": result.confusion_matrix,
            "false_positive_rate": result.false_positive_rate,
            "test_samples": result.test_samples,
        }
    )
    try:
        existing = session.scalar(
            select(ModelMetadata).where(
                ModelMetadata.model_name == result.model_name,
                ModelMetadata.model_version == result.model_version,
            )
        )
        if existing is None:
            record = ModelMetadata(
                model_name=result.model_name,
                model_version=result.model_version,
                artifact_path=result.artifact_path,
                artifact_hash=result.artifact_hash,
                framework="sklearn",
                accuracy=result.accuracy,
                precision_score=result.precision,
                recall_score=result.recall,
                f1_score=result.f1,
                training_samples=result.training_samples,
                is_active=True,
                promoted_at=datetime.now(UTC),
                notes=notes_payload,
            )
            session.add(record)
        else:
            existing.artifact_path = result.artifact_path
            existing.artifact_hash = result.artifact_hash
            existing.accuracy = result.accuracy
            existing.precision_score = result.precision
            existing.recall_score = result.recall
            existing.f1_score = result.f1
            existing.training_samples = result.training_samples
            existing.is_active = True
            existing.promoted_at = datetime.now(UTC)
            existing.notes = notes_payload

        session.commit()
        return True
    except SQLAlchemyError as exc:
        session.rollback()
        logger.warning("Skipping model_metadata DB log (%s).", type(exc).__name__)
        return False
    finally:
        if owns_session:
            session.close()


def train_message_model(
    *,
    corpus: tuple[tuple[str, str], ...] = TRAINING_CORPUS,
    artifact_path: Path | str = DEFAULT_ARTIFACT_PATH,
    test_size: float = 0.25,
    random_state: int = 42,
    session: Session | None = None,
    log_to_db: bool = True,
) -> TrainingResult:
    """Train TF-IDF + LogisticRegression with strict train/test split and save via joblib."""
    texts = [text for text, _ in corpus]
    labels = [label for _, label in corpus]

    # Strict separation before any vectorizer fitting to prevent data leakage.
    X_train, X_test, y_train, y_test = train_test_split(
        texts,
        labels,
        test_size=test_size,
        stratify=labels,
        random_state=random_state,
    )

    pipeline = Pipeline(
        steps=[
            (
                "tfidf",
                TfidfVectorizer(
                    ngram_range=(1, 2),
                    lowercase=True,
                    max_features=5000,
                    sublinear_tf=True,
                ),
            ),
            (
                "clf",
                LogisticRegression(
                    max_iter=1000,
                    class_weight="balanced",
                    random_state=random_state,
                ),
            ),
        ]
    )

    pipeline.fit(X_train, y_train)
    y_pred = pipeline.predict(X_test)

    acc = float(accuracy_score(y_test, y_pred))
    prec = float(precision_score(y_test, y_pred, pos_label="phishing", zero_division=0))
    rec = float(recall_score(y_test, y_pred, pos_label="phishing", zero_division=0))
    f1 = float(f1_score(y_test, y_pred, pos_label="phishing", zero_division=0))
    cm = confusion_matrix(y_test, y_pred, labels=["legitimate", "phishing"])
    tn, fp, fn, tp = int(cm[0][0]), int(cm[0][1]), int(cm[1][0]), int(cm[1][1])
    fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0

    out_path = Path(artifact_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(
        {
            "pipeline": pipeline,
            "model_version": MODEL_VERSION,
            "metrics": {
                "accuracy": acc,
                "precision": prec,
                "recall": rec,
                "f1": f1,
                "false_positive_rate": fpr,
                "confusion_matrix": [[tn, fp], [fn, tp]],
            },
        },
        out_path,
    )

    artifact_hash = _sha256_file(out_path)
    result = TrainingResult(
        model_name=MODEL_NAME,
        model_version=MODEL_VERSION,
        artifact_path=str(out_path),
        artifact_hash=artifact_hash,
        training_samples=len(X_train),
        test_samples=len(X_test),
        accuracy=round(acc, 4),
        precision=round(prec, 4),
        recall=round(rec, 4),
        f1=round(f1, 4),
        false_positive_rate=round(fpr, 4),
        confusion_matrix=[[tn, fp], [fn, tp]],
        logged_to_db=False,
    )

    logged = log_model_metadata(result, session=session) if log_to_db else False
    return TrainingResult(
        **{**result.__dict__, "logged_to_db": logged},
    )


if __name__ == "__main__":
    summary = train_message_model()
    print(json.dumps(summary.__dict__, indent=2))
