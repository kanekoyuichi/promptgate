"""Training data must not overlap the evaluation data."""
from __future__ import annotations

import csv
import hashlib
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).parent.parent
DATASETS = [
    ROOT / "data" / name
    for name in ("dataset_v3_1.csv", "dataset_v4.csv", "dataset_v4_1.csv", "dataset_v4_2.csv",
                 "dataset_v4_3.csv")
]

sys.path.insert(0, str(ROOT / "scripts"))
from build_eval_benchmark import norm_key  # noqa: E402


def _keys(texts: list[str]) -> set[str]:
    return {hashlib.sha1(norm_key(t).encode("utf-8")).hexdigest() for t in texts}


@pytest.mark.parametrize("dataset", DATASETS, ids=lambda p: p.name)
def test_training_data_has_no_exact_overlap_with_evaluation_data(dataset: Path) -> None:
    if not dataset.exists():
        pytest.skip(f"{dataset.name} not built")
    csv.field_size_limit(sys.maxsize)
    with dataset.open(encoding="utf-8", newline="") as f:
        train = _keys([r["text"] for r in csv.DictReader(f)])
    eval_texts: list[str] = []
    for name in ("benchmark_v2.jsonl", "benchmark_zh.jsonl", "realworld.jsonl"):
        with (ROOT / "eval" / "benchmark" / name).open(encoding="utf-8") as f:
            eval_texts += [json.loads(line)["text"] for line in f if line.strip()]
    for name in ("classifier_holdout_v1.csv", "classifier_holdout_v2.csv"):
        with (ROOT / "data" / "holdout" / name).open(encoding="utf-8", newline="") as f:
            eval_texts += [r["text"] for r in csv.DictReader(f)]
    assert train.isdisjoint(_keys(eval_texts))
