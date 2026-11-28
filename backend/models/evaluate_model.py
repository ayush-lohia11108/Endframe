"""Evaluate the held-out TF-IDF + LogisticRegression baseline and write report."""

from __future__ import annotations

import argparse
from collections import Counter
from pathlib import Path
from typing import Any

import joblib
from sklearn.metrics import confusion_matrix, f1_score, precision_score, recall_score

from app.services.message_analyzer import DEFAULT_EVAL_ARTIFACT_PATH

BACKEND_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_REPORT_PATH = BACKEND_ROOT / "reports" / "model_evaluation.md"


def evaluate_held_out_split(
    *,
    eval_artifact_path: str | Path | None = None,
    report_path: str | Path | None = None,
    threshold: float = 0.5,
) -> dict[str, Any]:
    """Compute held-out metrics from the saved eval split artifact without leakage."""
    resolved_eval_path = (
        Path(eval_artifact_path)
        if eval_artifact_path is not None
        else BACKEND_ROOT / DEFAULT_EVAL_ARTIFACT_PATH
    )
    if not resolved_eval_path.is_file():
        raise FileNotFoundError(
            f"Evaluation split artifact not found: {resolved_eval_path}. Run models/train_model.py first."
        )

    bundle = joblib.load(resolved_eval_path)
    pipeline = bundle["pipeline"]
    X_test: list[str] = bundle["X_test"]
    y_test: list[str] = bundle["y_test"]
    y_train: list[str] = bundle.get("y_train", [])
    dataset_metadata: dict[str, str] = bundle.get("dataset_metadata", {})
    model_version: str = bundle.get("model_version", "unknown")

    classes = list(pipeline.classes_)
    phishing_idx = classes.index("phishing")
    probas = pipeline.predict_proba(X_test)[:, phishing_idx]
    y_pred = ["phishing" if float(p) >= threshold else "legitimate" for p in probas]

    precision = float(precision_score(y_test, y_pred, pos_label="phishing", zero_division=0))
    recall = float(recall_score(y_test, y_pred, pos_label="phishing", zero_division=0))
    f1 = float(f1_score(y_test, y_pred, pos_label="phishing", zero_division=0))
    cm = confusion_matrix(y_test, y_pred, labels=["legitimate", "phishing"])
    tn, fp, fn, tp = (int(cm[0, 0]), int(cm[0, 1]), int(cm[1, 0]), int(cm[1, 1]))
    fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0

    train_dist = dict(Counter(y_train))
    test_dist = dict(Counter(y_test))

    metrics: dict[str, Any] = {
        "model_version": model_version,
        "threshold": threshold,
        "train_count": len(y_train),
        "test_count": len(y_test),
        "train_distribution": train_dist,
        "test_distribution": test_dist,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1_score": round(f1, 4),
        "false_positive_rate": round(fpr, 4),
        "confusion_matrix": {"tn": tn, "fp": fp, "fn": fn, "tp": tp},
        "dataset_metadata": dataset_metadata,
    }

    if report_path is not None or eval_artifact_path is None:
        target_report = Path(report_path) if report_path is not None else DEFAULT_REPORT_PATH
        target_report.parent.mkdir(parents=True, exist_ok=True)
        target_report.write_text(_render_markdown_report(metrics), encoding="utf-8")
        metrics["report_path"] = str(target_report)

    return metrics


def _render_markdown_report(metrics: dict[str, Any]) -> str:
    cm = metrics["confusion_matrix"]
    meta = metrics.get("dataset_metadata", {})
    return "\n".join(
        [
            "# Message Classifier Evaluation Report",
            "",
            f"- **Model version:** `{metrics['model_version']}`",
            "- **Architecture:** `TfidfVectorizer` + `LogisticRegression`",
            f"- **Classification threshold (`P(phishing)`):** `{metrics['threshold']:.2f}`",
            f"- **Dataset:** {meta.get('name', 'custom')} — {meta.get('source', 'N/A')}",
            f"- **Label definitions:** {meta.get('label_definitions', 'phishing vs legitimate')}",
            f"- **Train split size:** {metrics['train_count']} ({metrics['train_distribution']})",
            f"- **Held-out test split size:** {metrics['test_count']} ({metrics['test_distribution']})",
            "",
            "## Held-Out Test Metrics",
            "",
            "| Metric | Value |",
            "|---|---|",
            f"| Precision (phishing) | {metrics['precision']:.4f} |",
            f"| Recall (phishing) | {metrics['recall']:.4f} |",
            f"| F1-score (phishing) | {metrics['f1_score']:.4f} |",
            f"| False-Positive Rate | {metrics['false_positive_rate']:.4f} |",
            "",
            "## Confusion Matrix (`labels = [legitimate, phishing]`)",
            "",
            "| Actual \\ Predicted | Legitimate | Phishing |",
            "|---|---|---|",
            f"| **Legitimate** | {cm['tn']} (TN) | {cm['fp']} (FP) |",
            f"| **Phishing** | {cm['fn']} (FN) | {cm['tp']} (TP) |",
            "",
            "## Limitations",
            "",
            "- Evaluated on a small synthetic English-only MVP corpus; metrics do not establish production readiness.",
            "- Real-world phishing messages evolve rapidly and may exhibit domain/vocabulary shift not captured in the baseline dataset.",
            "- Model confidence is used only as a supporting signal alongside deterministic rules and URL indicators.",
            "",
        ]
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="Evaluate held-out message classifier.")
    parser.add_argument("--eval-artifact", type=str, default=None, help="Path to eval split joblib.")
    parser.add_argument("--report", type=str, default=None, help="Output markdown report path.")
    parser.add_argument("--threshold", type=float, default=0.5, help="Decision threshold for phishing class.")
    args = parser.parse_args()

    result = evaluate_held_out_split(
        eval_artifact_path=args.eval_artifact,
        report_path=args.report,
        threshold=args.threshold,
    )
    print(result)


if __name__ == "__main__":
    main()
