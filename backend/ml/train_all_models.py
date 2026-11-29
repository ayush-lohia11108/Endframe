"""Reproducible end-to-end training orchestrator for all PhishGuard AI ML models.

Usage (from backend/):
    python -m ml.train_all_models
    python ml/train_all_models.py --no-db
"""

from __future__ import annotations

import argparse
import hashlib
import json
import platform
import random
import sys
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
import sklearn

BACKEND_ROOT = Path(__file__).resolve().parents[1]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from ml.clean_and_split import verify_message_no_leakage, verify_url_no_leakage
from ml.train_message_model import (
    HYBRID_ARTIFACT_PATH,
    MESSAGE_REPORT_PATH,
    train_message_pipeline,
)
from ml.train_url_model import (
    DEFAULT_ARTIFACT_PATH as URL_ARTIFACT_PATH,
)
from ml.train_url_model import (
    DEFAULT_REPORT_PATH as URL_REPORT_PATH,
)
from ml.train_url_model import (
    train_url_model,
)

PROCESSED_DATA_DIR = BACKEND_ROOT / "data" / "processed"
SUMMARY_REPORT_PATH = BACKEND_ROOT / "models" / "reports" / "training_summary.json"

REQUIRED_SPLITS = (
    "url_train.parquet",
    "url_val.parquet",
    "url_test.parquet",
    "msg_train.parquet",
    "msg_val.parquet",
    "msg_test.parquet",
)


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def validate_datasets_and_leakage(processed_dir: Path) -> dict[str, Any]:
    """Ensure all required dataset splits exist and have zero train/val/test leakage."""
    missing = [name for name in REQUIRED_SPLITS if not (processed_dir / name).is_file()]
    if missing:
        raise FileNotFoundError(
            f"Missing required processed dataset splits in {processed_dir}: {', '.join(missing)}. "
            "Run `python -m ml.clean_and_split` first."
        )

    u_tr = pd.read_parquet(processed_dir / "url_train.parquet")
    u_va = pd.read_parquet(processed_dir / "url_val.parquet")
    u_te = pd.read_parquet(processed_dir / "url_test.parquet")
    url_leakage = verify_url_no_leakage(u_tr, u_va, u_te)
    if any(v > 0 for v in url_leakage.values()):
        raise RuntimeError(f"URL dataset leakage detected: {url_leakage}")

    m_tr = pd.read_parquet(processed_dir / "msg_train.parquet")
    m_va = pd.read_parquet(processed_dir / "msg_val.parquet")
    m_te = pd.read_parquet(processed_dir / "msg_test.parquet")
    msg_leakage = verify_message_no_leakage(m_tr, m_va, m_te)
    if any(v > 0 for v in msg_leakage.values()):
        raise RuntimeError(f"Message dataset leakage detected: {msg_leakage}")

    checksums = {name: _sha256_file(processed_dir / name) for name in REQUIRED_SPLITS}
    return {
        "checksums": checksums,
        "url_leakage": url_leakage,
        "message_leakage": msg_leakage,
    }


def train_all_models(
    *,
    processed_dir: Path = PROCESSED_DATA_DIR,
    summary_path: Path = SUMMARY_REPORT_PATH,
    seed: int = 42,
    url_threshold: float = 0.55,
    log_to_db: bool = True,
) -> dict[str, Any]:
    """Validate datasets, train URL and Message models, evaluate, and write summary."""
    random.seed(seed)
    np.random.seed(seed)

    dataset_info = validate_datasets_and_leakage(processed_dir)

    url_result = train_url_model(
        processed_dir=processed_dir,
        artifact_path=URL_ARTIFACT_PATH,
        report_path=URL_REPORT_PATH,
        decision_threshold=url_threshold,
        random_state=seed,
        log_to_db=log_to_db,
    )

    msg_result = train_message_pipeline(
        processed_dir=processed_dir,
        artifact_path=HYBRID_ARTIFACT_PATH,
        report_path=MESSAGE_REPORT_PATH,
        random_state=seed,
        log_to_db=log_to_db,
    )

    summary: dict[str, Any] = {
        "status": "success",
        "trained_at": datetime.now(UTC).isoformat(),
        "random_seed": seed,
        "environment": {
            "python_version": platform.python_version(),
            "scikit_learn_version": sklearn.__version__,
        },
        "datasets": dataset_info,
        "url_model": asdict(url_result),
        "message_model": asdict(msg_result),
    }

    summary_path.parent.mkdir(parents=True, exist_ok=True)
    summary_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return summary


def main() -> int:
    parser = argparse.ArgumentParser(description="Train and evaluate all PhishGuard AI ML models.")
    parser.add_argument("--processed-dir", type=Path, default=PROCESSED_DATA_DIR)
    parser.add_argument("--summary-path", type=Path, default=SUMMARY_REPORT_PATH)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--url-threshold", type=float, default=0.55)
    parser.add_argument("--no-db", action="store_true")
    args = parser.parse_args()

    try:
        summary = train_all_models(
            processed_dir=args.processed_dir,
            summary_path=args.summary_path,
            seed=args.seed,
            url_threshold=args.url_threshold,
            log_to_db=not args.no_db,
        )
        print(json.dumps(summary, indent=2))
        return 0
    except Exception as exc:  # noqa: BLE001
        print(
            json.dumps({"status": "failed", "error": f"{type(exc).__name__}: {exc}"}),
            file=sys.stderr,
        )
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
