"""Train and persist the TF-IDF + LogisticRegression baseline message classifier."""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import Any

import joblib
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline

from app.services.message_analyzer import (
    DEFAULT_EVAL_ARTIFACT_PATH,
    DEFAULT_MODEL_ARTIFACT_PATH,
    MODEL_VERSION,
)
from models.dataset import DATASET_METADATA, load_training_dataset

BACKEND_ROOT = Path(__file__).resolve().parents[1]


def build_baseline_pipeline() -> Pipeline:
    """Create the TF-IDF + LogisticRegression baseline pipeline."""
    return Pipeline(
        steps=[
            (
                "tfidf",
                TfidfVectorizer(
                    lowercase=True,
                    ngram_range=(1, 2),
                    sublinear_tf=True,
                    min_df=1,
                    max_features=10000,
                ),
            ),
            (
                "clf",
                LogisticRegression(
                    max_iter=1000,
                    random_state=42,
                    class_weight="balanced",
                ),
            ),
        ]
    )


def train_and_save(
    *,
    dataset_path: str | Path | None = None,
    model_output_path: str | Path | None = None,
    eval_output_path: str | Path | None = None,
    test_size: float = 0.25,
    random_state: int = 42,
) -> dict[str, Any]:
    """Split data cleanly, fit the baseline pipeline on train only, and save artifacts."""
    texts, labels = load_training_dataset(dataset_path)
    X_train, X_test, y_train, y_test = train_test_split(
        texts,
        labels,
        test_size=test_size,
        random_state=random_state,
        stratify=labels,
    )

    pipeline = build_baseline_pipeline()
    pipeline.fit(X_train, y_train)

    resolved_model_path = (
        Path(model_output_path)
        if model_output_path is not None
        else BACKEND_ROOT / DEFAULT_MODEL_ARTIFACT_PATH
    )
    resolved_eval_path = (
        Path(eval_output_path)
        if eval_output_path is not None
        else BACKEND_ROOT / DEFAULT_EVAL_ARTIFACT_PATH
    )

    resolved_model_path.parent.mkdir(parents=True, exist_ok=True)
    resolved_eval_path.parent.mkdir(parents=True, exist_ok=True)

    joblib.dump(pipeline, resolved_model_path)
    joblib.dump(
        {
            "pipeline": pipeline,
            "X_train": X_train,
            "X_test": X_test,
            "y_train": y_train,
            "y_test": y_test,
            "model_version": MODEL_VERSION,
            "test_size": test_size,
            "random_state": random_state,
            "dataset_metadata": DATASET_METADATA,
        },
        resolved_eval_path,
    )

    return {
        "model_path": str(resolved_model_path),
        "eval_path": str(resolved_eval_path),
        "train_count": len(X_train),
        "test_count": len(X_test),
        "classes": list(pipeline.classes_),
        "model_version": MODEL_VERSION,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Train TF-IDF + LogisticRegression baseline.")
    parser.add_argument("--dataset", type=str, default=None, help="Optional CSV path with text,label columns.")
    parser.add_argument("--output", type=str, default=None, help="Output path for fitted pipeline joblib.")
    parser.add_argument("--eval-output", type=str, default=None, help="Output path for held-out eval split joblib.")
    parser.add_argument("--test-size", type=float, default=0.25, help="Held-out test split fraction.")
    parser.add_argument("--random-state", type=int, default=42, help="Random seed for reproducible split.")
    args = parser.parse_args()

    summary = train_and_save(
        dataset_path=args.dataset,
        model_output_path=args.output,
        eval_output_path=args.eval_output,
        test_size=args.test_size,
        random_state=args.random_state,
    )
    print(summary)


if __name__ == "__main__":
    main()
