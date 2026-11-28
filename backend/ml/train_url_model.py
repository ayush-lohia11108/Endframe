"""Offline baseline trainer comparing Logistic Regression vs Random Forest on static URL features.

Extracts purely offline lexical/structural features via `app.services.url_analyzer`,
strictly separates train/test splits, selects the better model, saves it via joblib,
and records Precision, Recall, F1, confusion matrix, and FPR into `model_metadata`.
"""

from __future__ import annotations

import hashlib
import json
import logging
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import joblib
from sklearn.ensemble import RandomForestClassifier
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
from sklearn.preprocessing import StandardScaler
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.db.base import get_engine
from app.db.models import ModelMetadata
from app.services.url_analyzer import analyze_url

logger = logging.getLogger(__name__)

MODEL_NAME = "url_static_baseline"
MODEL_VERSION = "url-baseline-v1"
DEFAULT_ARTIFACT_PATH = (
    Path(__file__).resolve().parents[1] / "models" / "artifacts" / "url_baseline_v1.joblib"
)

FEATURE_NAMES: tuple[str, ...] = (
    "url_length",
    "hostname_length",
    "path_length",
    "query_length",
    "has_query",
    "has_fragment",
    "dot_count",
    "hyphen_count",
    "digit_count",
    "label_count",
    "subdomain_count",
    "is_ip",
    "is_idn",
    "has_punycode",
    "has_suspicious_tld",
    "url_entropy",
    "hostname_entropy",
    "path_entropy",
    "is_http",
)

# Balanced offline URL training corpus (phishing vs legitimate).
URL_TRAINING_CORPUS: tuple[tuple[str, str], ...] = (
    # Phishing-like static patterns (24)
    ("http://192.168.1.45:8080/sbi/login.php", "phishing"),
    ("https://xn--80ak6aa92e.com/apple-id/verify", "phishing"),
    ("https://paypal-secure-login-verify.xyz/auth/session", "phishing"),
    ("http://login.verify.account.microsoft.support-portal.tk/signin", "phishing"),
    ("https://hdfc-kyc-update-alert.icu/netbanking/otp", "phishing"),
    ("https://sbi-online-yono-verify.top/kyc?redirect=https://evil.xyz/steal", "phishing"),
    ("http://198.51.100.77/admin/confirm-password", "phishing"),
    ("https://icici-bank-reward-claim.cam/login?next=https://bad.tk/a", "phishing"),
    ("https://x9k4m2p7q8z1v6b3n5w0.xyz/a1B2c3D4e5F6g7H8i9J0", "phishing"),
    ("https://indiapost-parcel-fee.sbs/track/pay?id=99182&ref=sms&src=dl&tok=a1b2c3d4e5f6&redir=http://x.tk", "phishing"),
    ("http://amazon-prime-billing-suspended.click/renew", "phishing"),
    ("https://netflix-payment-update-required.rest/card", "phishing"),
    ("https://axis-bank-auth-check.link/verify-pin", "phishing"),
    ("http://paytm-kyc-helpdesk-online.work/wallet", "phishing"),
    ("https://dhl-express-customs-clearance.gq/pay", "phishing"),
    ("https://login.secure.apple.verify.session-check.ml/id", "phishing"),
    ("http://203.0.113.19/oauth/authorize", "phishing"),
    ("https://incometax-refund-portal-in.buzz/claim", "phishing"),
    ("https://coinbase-wallet-security-alert.cfd/2fa", "phishing"),
    ("http://docusign-view-invoice-urgent.mov/sign", "phishing"),
    ("https://phonepe-upi-cashback-claim.quest/upi", "phishing"),
    ("https://github-token-security-verify.zip/login", "phishing"),
    ("http://kotak-mahindra-kyc-update.ga/verify", "phishing"),
    ("https://stripe-payout-hold-verify.cf/account", "phishing"),
    # Legitimate static patterns (24)
    ("https://www.google.com/search?q=fastapi", "legitimate"),
    ("https://github.com/fastapi/fastapi", "legitimate"),
    ("https://docs.python.org/3/library/urllib.parse.html", "legitimate"),
    ("https://www.sbi.co.in/web/personal-banking", "legitimate"),
    ("https://www.hdfcbank.com/personal/ways-to-bank", "legitimate"),
    ("https://www.icicibank.com/personal-banking", "legitimate"),
    ("https://www.paypal.com/us/home", "legitimate"),
    ("https://login.microsoftonline.com/", "legitimate"),
    ("https://www.apple.com/icloud/", "legitimate"),
    ("https://www.amazon.in/gp/help/customer/display.html", "legitimate"),
    ("https://www.netflix.com/browse", "legitimate"),
    ("https://www.dhl.com/en/express/tracking.html", "legitimate"),
    ("https://www.indiapost.gov.in/vas/Pages/IndiaPostHome.aspx", "legitimate"),
    ("https://www.incometax.gov.in/iec/foportal/", "legitimate"),
    ("https://www.npci.org.in/what-we-do/upi/product-overview", "legitimate"),
    ("https://en.wikipedia.org/wiki/Phishing", "legitimate"),
    ("https://stackoverflow.com/questions/tagged/python", "legitimate"),
    ("https://pypi.org/project/scikit-learn/", "legitimate"),
    ("https://www.axisbank.com/retail/cards", "legitimate"),
    ("https://www.kotak.com/en/personal-banking.html", "legitimate"),
    ("https://paytm.com/recharge", "legitimate"),
    ("https://www.phonepe.com/business-solutions/", "legitimate"),
    ("https://www.linkedin.com/feed/", "legitimate"),
    ("https://developer.mozilla.org/en-US/docs/Web/HTTP", "legitimate"),
)


def extract_url_feature_vector(url: str) -> list[float]:
    """Extract a deterministic numeric feature vector from static URL analysis."""
    f = analyze_url(url).features
    return [
        float(f.url_length),
        float(f.hostname_length),
        float(f.path_length),
        float(f.query_length),
        1.0 if f.has_query else 0.0,
        1.0 if f.has_fragment else 0.0,
        float(f.dot_count),
        float(f.hyphen_count),
        float(f.digit_count),
        float(f.label_count),
        float(f.subdomain_count),
        1.0 if f.is_ip else 0.0,
        1.0 if f.is_idn else 0.0,
        1.0 if f.has_punycode else 0.0,
        1.0 if f.has_suspicious_tld else 0.0,
        float(f.url_entropy),
        float(f.hostname_entropy),
        float(f.path_entropy),
        1.0 if f.scheme == "http" else 0.0,
    ]


@dataclass(frozen=True)
class ModelEvalMetrics:
    algorithm: str
    accuracy: float
    precision: float
    recall: float
    f1: float
    false_positive_rate: float
    confusion_matrix: list[list[int]]


@dataclass(frozen=True)
class UrlTrainingResult:
    model_name: str
    model_version: str
    selected_algorithm: str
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
    comparison: dict[str, dict[str, Any]]
    logged_to_db: bool


def _evaluate(name: str, estimator: Any, X_test: list[list[float]], y_test: list[str]) -> ModelEvalMetrics:
    y_pred = estimator.predict(X_test)
    acc = float(accuracy_score(y_test, y_pred))
    prec = float(precision_score(y_test, y_pred, pos_label="phishing", zero_division=0))
    rec = float(recall_score(y_test, y_pred, pos_label="phishing", zero_division=0))
    f1 = float(f1_score(y_test, y_pred, pos_label="phishing", zero_division=0))
    cm = confusion_matrix(y_test, y_pred, labels=["legitimate", "phishing"])
    tn, fp, fn, tp = int(cm[0][0]), int(cm[0][1]), int(cm[1][0]), int(cm[1][1])
    fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0
    return ModelEvalMetrics(
        algorithm=name,
        accuracy=round(acc, 4),
        precision=round(prec, 4),
        recall=round(rec, 4),
        f1=round(f1, 4),
        false_positive_rate=round(fpr, 4),
        confusion_matrix=[[tn, fp], [fn, tp]],
    )


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def log_url_model_metadata(
    result: UrlTrainingResult,
    *,
    session: Session | None = None,
) -> bool:
    """Persist URL model metrics and comparison summary into `model_metadata`."""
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
            "selected_algorithm": result.selected_algorithm,
            "confusion_matrix_labels": ["legitimate", "phishing"],
            "confusion_matrix": result.confusion_matrix,
            "false_positive_rate": result.false_positive_rate,
            "test_samples": result.test_samples,
            "comparison": result.comparison,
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
            session.add(
                ModelMetadata(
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
            )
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
        logger.warning("Skipping url model_metadata DB log (%s).", type(exc).__name__)
        return False
    finally:
        if owns_session:
            session.close()


def train_url_model(
    *,
    corpus: tuple[tuple[str, str], ...] = URL_TRAINING_CORPUS,
    artifact_path: Path | str = DEFAULT_ARTIFACT_PATH,
    test_size: float = 0.25,
    random_state: int = 42,
    session: Session | None = None,
    log_to_db: bool = True,
) -> UrlTrainingResult:
    """Compare Logistic Regression vs Random Forest on static URL features and save the winner."""
    urls = [u for u, _ in corpus]
    labels = [lbl for _, lbl in corpus]

    X_urls_train, X_urls_test, y_train, y_test = train_test_split(
        urls,
        labels,
        test_size=test_size,
        stratify=labels,
        random_state=random_state,
    )

    X_train = [extract_url_feature_vector(u) for u in X_urls_train]
    X_test = [extract_url_feature_vector(u) for u in X_urls_test]

    logreg = Pipeline(
        steps=[
            ("scaler", StandardScaler()),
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
    rf = RandomForestClassifier(
        n_estimators=100,
        class_weight="balanced",
        random_state=random_state,
    )

    logreg.fit(X_train, y_train)
    rf.fit(X_train, y_train)

    logreg_metrics = _evaluate("logistic_regression", logreg, X_test, y_test)
    rf_metrics = _evaluate("random_forest", rf, X_test, y_test)

    candidates = [
        (logreg, logreg_metrics),
        (rf, rf_metrics),
    ]
    best_model, best_metrics = max(
        candidates,
        key=lambda item: (item[1].f1, -item[1].false_positive_rate, item[1].accuracy),
    )

    out_path = Path(artifact_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(
        {
            "pipeline": best_model,
            "model_name": MODEL_NAME,
            "model_version": MODEL_VERSION,
            "selected_algorithm": best_metrics.algorithm,
            "feature_names": FEATURE_NAMES,
            "metrics": best_metrics.__dict__,
        },
        out_path,
    )

    artifact_hash = _sha256_file(out_path)
    comparison = {
        "logistic_regression": logreg_metrics.__dict__,
        "random_forest": rf_metrics.__dict__,
    }

    result = UrlTrainingResult(
        model_name=MODEL_NAME,
        model_version=MODEL_VERSION,
        selected_algorithm=best_metrics.algorithm,
        artifact_path=str(out_path),
        artifact_hash=artifact_hash,
        training_samples=len(X_train),
        test_samples=len(X_test),
        accuracy=best_metrics.accuracy,
        precision=best_metrics.precision,
        recall=best_metrics.recall,
        f1=best_metrics.f1,
        false_positive_rate=best_metrics.false_positive_rate,
        confusion_matrix=best_metrics.confusion_matrix,
        comparison=comparison,
        logged_to_db=False,
    )

    logged = log_url_model_metadata(result, session=session) if log_to_db else False
    return UrlTrainingResult(**{**result.__dict__, "logged_to_db": logged})


if __name__ == "__main__":
    summary = train_url_model()
    print(json.dumps(summary.__dict__, indent=2))
