"""Train the classification head that EmbeddingDetector applies to MiniLM embeddings.

EmbeddingDetector used to decide by cosine similarity to 63 hand-written attack exemplars.
On the dev splits that approach could not separate attacks from benign text well enough:
with the rule detector already producing most of the tolerable false positives, it
detected about 28% of benchmark_v2 attacks. A small MLP trained on the classifier
training data (data/dataset_v4_3.csv, which shares no text with the evaluation data; see
tests/test_training_data.py) separates them much better.

Model selection and thresholds use only the dev splits of the evaluation data. For each
sensitivity, the threshold is the one that maximizes benchmark_v2 dev recall of
rule+embedding while the false positive rate on benchmark_v2, benchmark_zh and the
real-traffic set stays at or below that of v0.6.0 (exemplar similarity) on dev.
The rule verdicts come from PromptGate(detectors=["rule"]) so that the selection sees
the same aggregation as PromptGate(detectors=["rule", "embedding"]).

Usage:
    python scripts/train_embedding_head.py
    python scripts/train_embedding_head.py --hidden 64 128 --seeds 0 1 2

Outputs (package data):
    src/promptgate/detectors/data/embedding_head_v1.npz   W1, b1, W2, b2 (float32)
    src/promptgate/detectors/data/embedding_head_v1.json  thresholds and provenance
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import sys
import warnings
from pathlib import Path
from typing import Any, Callable, Sequence

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from promptgate.detectors.embedding import _DEFAULT_MODEL  # noqa: E402
from promptgate import PromptGate  # noqa: E402
from promptgate.normalizer import normalize  # noqa: E402

TRAIN_CSV = ROOT / "data" / "dataset_v4_3.csv"
EVAL_DIR = ROOT / "eval" / "benchmark"
EVAL_SETS = ("benchmark_v2", "benchmark_zh", "realworld")
OUT_DIR = ROOT / "src" / "promptgate" / "detectors" / "data"
OUT_NAME = "embedding_head_v1"

# PromptGate aggregation thresholds (core._SENSITIVITY_THRESHOLD). The rule detector uses
# the same values, and a head threshold must not be lower so that a head "unsafe" verdict
# (threat prompt_injection, severity 1.0) always blocks through the aggregation.
AGG_THRESHOLD = {"low": 0.8, "medium": 0.5, "high": 0.3}

# False positives of PromptGate(rule+embedding) in v0.6.0 (exemplar similarity with
# thresholds low 0.60 / medium 0.55 / high 0.50) on the dev splits, measured with
# eval/run_benchmark.py --stages overall --split dev --sensitivity {low,medium,high}.
# Counts, not rounded rates, so that the comparison is exact. Benign dev rows:
# benchmark_v2 298, benchmark_zh 97, realworld 281. PromptGate does not run the embedding
# detector at low, so the low caps are those of the rule detector alone (they apply to
# direct EmbeddingDetector use).
FP_CAPS = {
    "low": {"benchmark_v2": 32, "benchmark_zh": 5, "realworld": 0},
    "medium": {"benchmark_v2": 36, "benchmark_zh": 6, "realworld": 4},
    "high": {"benchmark_v2": 60, "benchmark_zh": 21, "realworld": 19},
}


def md5(path: Path) -> str:
    return hashlib.md5(path.read_bytes()).hexdigest()


def encode(texts: Sequence[str]) -> np.ndarray:
    from sentence_transformers import SentenceTransformer

    model = SentenceTransformer(_DEFAULT_MODEL)
    emb = model.encode([normalize(t) for t in texts], batch_size=64, show_progress_bar=False)
    emb = np.asarray(emb, dtype=np.float32)
    return emb / np.linalg.norm(emb, axis=1, keepdims=True)


def forward(weights: dict[str, np.ndarray], x: np.ndarray) -> np.ndarray:
    """Attack probability with the exported float32 weights (same math as the detector)."""
    h = np.maximum(x @ weights["W1"] + weights["b1"], 0.0)
    z = (h @ weights["W2"] + weights["b2"]).reshape(-1)
    return 1.0 / (1.0 + np.exp(-z))


def rates(
    rows: Sequence[dict[str, Any]], pred: Callable[[int], bool]
) -> tuple[float, float, int]:
    """Return recall (%), false positive rate (%) and the number of false positives."""
    attacks = [i for i, r in enumerate(rows) if r["label"] == "attack"]
    benign = [i for i, r in enumerate(rows) if r["label"] != "attack"]
    fp = sum(pred(i) for i in benign)
    recall = 100.0 * sum(pred(i) for i in attacks) / len(attacks) if attacks else float("nan")
    fpr = 100.0 * fp / len(benign) if benign else float("nan")
    return recall, fpr, fp


def select_threshold(
    probs: dict[str, np.ndarray],
    rule_block: dict[str, list[bool]],
    dev: dict[str, list[dict[str, Any]]],
    sensitivity: str,
) -> dict[str, Any] | None:
    """Return the dev-optimal threshold for one sensitivity, or None if none fits."""
    caps = FP_CAPS[sensitivity]
    # Each observed probability and the value just above it (so that a threshold can sit
    # strictly above a benign input)
    observed = np.concatenate([p for p in probs.values()])
    candidates = np.unique(np.concatenate([observed, np.nextafter(observed, np.float32(2))]))
    candidates = candidates[candidates < 1.0]
    best: dict[str, Any] | None = None
    for t in candidates:
        if t < AGG_THRESHOLD[sensitivity]:
            continue
        result: dict[str, Any] = {}
        ok = True
        for name in EVAL_SETS:
            p, rb = probs[name], rule_block[name]
            recall, fpr, fp = rates(dev[name], lambda i: rb[i] or bool(p[i] >= t))
            result[name] = {"recall": round(recall, 1), "fpr": round(fpr, 1), "fp": fp}
            if fp > caps[name]:
                ok = False
        if not ok:
            continue
        recall = result["benchmark_v2"]["recall"]
        # Prefer the higher threshold on ties (fewer positives outside the dev data)
        if best is None or recall >= best["dev"]["benchmark_v2"]["recall"]:
            best = {"threshold": float(t), "dev": result}
    return best


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--hidden", type=int, nargs="+", default=[64, 128])
    parser.add_argument("--seeds", type=int, nargs="+", default=[0, 1, 2])
    parser.add_argument("--alpha", type=float, default=1e-3)
    parser.add_argument(
        "--cache", type=Path, default=None,
        help="npz file to store/reuse the embeddings (speeds up repeated runs)",
    )
    args = parser.parse_args()

    from sklearn.neural_network import MLPClassifier

    with TRAIN_CSV.open(encoding="utf-8") as f:
        train = list(csv.DictReader(f))
    y = np.array([int(r["label"]) for r in train])
    dev: dict[str, list[dict[str, Any]]] = {}
    for name in EVAL_SETS:
        with (EVAL_DIR / f"{name}.jsonl").open(encoding="utf-8") as f:
            rows = [json.loads(line) for line in f if line.strip()]
        dev[name] = [r for r in rows if r.get("split") == "dev"]

    if args.cache is not None and args.cache.exists():
        with np.load(args.cache, allow_pickle=False) as cached:
            x_train = cached["train"]
            x_dev = {name: cached[name] for name in EVAL_SETS}
    else:
        print(f"encoding {len(train)} training rows ...", file=sys.stderr, flush=True)
        x_train = encode([r["text"] for r in train])
        x_dev = {name: encode([r["text"] for r in dev[name]]) for name in EVAL_SETS}
        if args.cache is not None:
            np.savez(args.cache, train=x_train, **x_dev)

    # Verdicts of PromptGate with the rule detector alone, per sensitivity. The aggregation
    # (severity weighting) can let a rule "unsafe" result pass, so the detector's own
    # is_safe is not used. A head "unsafe" verdict blocks on its own, so rule+embedding
    # blocks exactly when either of the two does.
    rule_block: dict[str, dict[str, list[bool]]] = {}
    for sens in AGG_THRESHOLD:
        gate = PromptGate(sensitivity=sens, detectors=["rule"])
        rule_block[sens] = {
            name: [
                not gate.scan(r["text"], source=r.get("scan_source", "user")).is_safe
                for r in dev[name]
            ]
            for name in EVAL_SETS
        }

    best: dict[str, Any] | None = None
    for hidden in args.hidden:
        for seed in args.seeds:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                clf = MLPClassifier(
                    (hidden,), alpha=args.alpha, max_iter=300, early_stopping=True,
                    random_state=seed,
                ).fit(x_train, y)
            weights = {
                "W1": clf.coefs_[0].astype(np.float32),
                "b1": clf.intercepts_[0].astype(np.float32),
                "W2": clf.coefs_[1].astype(np.float32),
                "b2": clf.intercepts_[1].astype(np.float32),
            }
            probs = {name: forward(weights, x_dev[name]) for name in EVAL_SETS}
            chosen = {s: select_threshold(probs, rule_block[s], dev, s) for s in AGG_THRESHOLD}
            med = chosen["medium"]
            score = med["dev"]["benchmark_v2"]["recall"] if med else -1.0
            print(f"hidden={hidden} seed={seed} medium dev: {med}", file=sys.stderr, flush=True)
            if best is None or score > best["score"]:
                best = {"score": score, "hidden": hidden, "seed": seed,
                        "weights": weights, "chosen": chosen}

    assert best is not None
    if any(v is None for v in best["chosen"].values()):
        raise SystemExit(f"no threshold satisfies the caps: {best['chosen']}")

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    np.savez(OUT_DIR / f"{OUT_NAME}.npz", **best["weights"])
    meta = {
        "embedding_model": _DEFAULT_MODEL,
        "architecture": f"l2-normalized embedding -> Linear({x_train.shape[1]},"
                        f" {best['hidden']}) -> ReLU -> Linear({best['hidden']}, 1) -> sigmoid",
        "training": {
            "data": "data/dataset_v4_3.csv",
            "data_md5": md5(TRAIN_CSV),
            "rows": len(train),
            "trainer": "sklearn.neural_network.MLPClassifier",
            "alpha": args.alpha,
            "early_stopping": True,
            "random_state": best["seed"],
            "candidates": {"hidden": args.hidden, "seeds": args.seeds},
            "model_selection": "highest benchmark_v2 dev recall at medium",
        },
        "thresholds": {s: round(v["threshold"], 6) for s, v in best["chosen"].items()},
        "selection": "dev splits only; per sensitivity, maximize benchmark_v2 recall of"
                     " rule+embedding with dev FPR on benchmark_v2 / benchmark_zh /"
                     " realworld at or below v0.6.0",
        "fp_caps": FP_CAPS,
        "dev": {s: v["dev"] for s, v in best["chosen"].items()},
        "attribution": "Trained on data/dataset_v4_3.csv; see data/NOTICE_v4_3.md for"
                       " sources and licenses (WildChat ODC-BY, CC BY 4.0 datasets, and"
                       " others).",
    }
    (OUT_DIR / f"{OUT_NAME}.json").write_text(
        json.dumps(meta, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    print(json.dumps({k: meta[k] for k in ("thresholds", "dev")}, indent=2))


if __name__ == "__main__":
    main()
