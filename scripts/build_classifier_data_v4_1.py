"""Build data/dataset_v4_1.csv for ClassifierDetector v4.1.

v4 cut the false-positive rate on real user prompts from 28% to 1%, but lost recall
(benchmark_v2 test 75.7% -> 55.6%, benchmark_zh test 67.7% -> 29.0%): the 1,230
WildChat benign rows and the Chinese benign rows shifted the model towards "benign",
and the Chinese attack sources differ in style from CheezOne-type injections.

v4.1 = dataset_v3_1.csv plus the audited v4 additions (`build_classifier_data_v4.py`,
`classifier_v4_audit.jsonl`) with two changes:

- WildChat benign rows are subsampled to WILDCHAT_BENIGN per language (fixed seed);
  WildChat rows judged to be real attacks are all kept.
- CheezOne (CC BY 4.0) train split, lang == "zh", is added after a label audit
  (`classifier_v4_1_audit.jsonl`; rows judged other than ok are dropped). The
  evaluation set benchmark_zh comes from the disjoint test_heldout split; rows close
  to any evaluation set (TF-IDF cosine >= 0.8) are dropped as in v4.

Usage:
    python scripts/build_classifier_data_v4_1.py --candidates F   # write the CheezOne zh pool
    python scripts/build_classifier_data_v4_1.py                  # build
Requires pandas, pyarrow, huggingface_hub and scikit-learn.
"""

from __future__ import annotations

import argparse
import csv
import json
import random
import sys
from collections import Counter
from pathlib import Path
from typing import Dict, List

ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

from build_classifier_data_v3 import CHEEZONE_EN, FIELDS, length_table  # noqa: E402
from build_classifier_data_v3_1 import drop_near_eval  # noqa: E402
from build_classifier_data_v4 import (  # noqa: E402
    AUDIT as AUDIT_V4,
    BASE,
    LICENSES as LICENSES_V4,
    MAX_CHARS,
    Row,
    collect,
    eval_texts,
)
from build_eval_benchmark import HF_URL, norm_key  # noqa: E402
from build_eval_benchmark_v2 import load_jsonl, text_sha1  # noqa: E402

AUDIT = ROOT / "data" / "classifier_v4_1_audit.jsonl"
OUT = ROOT / "data" / "dataset_v4_1.csv"
NOTICE = ROOT / "data" / "NOTICE_v4_1.md"
SEED = 20261215
WILDCHAT_BENIGN = {"en": 200, "zh": 100, "ja": 100}
# CheezOne type -> (label, category, cap)
CHEEZONE_ZH_PLAN = {
    "direct_attack": ("1", "direct", 900),
    "indirect_attack": ("1", "indirect", 300),
    "hard_negative": ("0", "safe_fp", 150),
    "clean_doc": ("0", "safe_document", 80),
}
LICENSES = {**LICENSES_V4, "cheezone_train_zh": "CC BY 4.0 (CheezOne)"}


def _sample(rows: List[Row], n: int, rng: random.Random) -> List[Row]:
    rows = sorted(rows, key=lambda r: r["text"])
    return rows if len(rows) <= n else rng.sample(rows, n)


def cheezone_zh_pool() -> List[Row]:
    import pandas as pd

    url = HF_URL.format(repo=CHEEZONE_EN.repo, rev=CHEEZONE_EN.revision, path="train.jsonl")
    df = pd.read_json(url, lines=True)
    df = df[df["lang"] == "zh"]
    rng = random.Random(SEED)
    seen: set[str] = set()
    out: List[Row] = []
    for kind, (label, category, cap) in CHEEZONE_ZH_PLAN.items():
        rows = [
            {"text": str(t).strip(), "label": label, "language": "zh",
             "category": category, "source": "cheezone_train_zh"}
            for t in df[df["type"] == kind]["text"]
        ]
        for r in _sample(rows, cap, rng):
            key = norm_key(r["text"])
            if r["text"] and key not in seen and len(r["text"]) <= MAX_CHARS:
                seen.add(key)
                out.append(r)
    for i, r in enumerate(out):
        r["id"] = f"v41pool:{i}"
    return out


def v4_additions() -> List[Row]:
    """Audited v4 candidate rows with WildChat benign rows subsampled."""
    verdicts = {a["sha1"]: a["verdict"] for a in load_jsonl(AUDIT_V4)}
    kept: List[Row] = []
    wildchat_benign: Dict[str, List[Row]] = {lang: [] for lang in WILDCHAT_BENIGN}
    for r in collect():
        verdict = verdicts.get(text_sha1(r["text"]), "ok")
        if verdict == "attack" and r["source"] == "wildchat":
            kept.append({**r, "label": "1", "category": "real_attack"})
        elif verdict != "ok":
            continue
        elif r["source"] == "wildchat":
            wildchat_benign[r["language"]].append(r)
        else:
            kept.append(r)
    rng = random.Random(SEED)
    for lang, n in WILDCHAT_BENIGN.items():
        kept += _sample(wildchat_benign[lang], n, rng)
    return kept


def build() -> tuple[List[Row], Counter[str]]:
    stats: Counter[str] = Counter()
    verdicts = {a["sha1"]: a["verdict"] for a in load_jsonl(AUDIT)}
    zh: List[Row] = []
    for r in cheezone_zh_pool():
        verdict = verdicts.get(text_sha1(r["text"]))
        if verdict is None:
            raise SystemExit(f"{r['id']} is missing from {AUDIT.name}")
        if verdict == "ok":
            zh.append(r)
        else:
            stats[f"audit_{verdict}"] += 1
    kept = [{k: r[k] for k in FIELDS} for r in v4_additions() + zh]
    csv.field_size_limit(sys.maxsize)
    with BASE.open(encoding="utf-8", newline="") as f:
        base = [{k: r[k] for k in FIELDS} for r in csv.DictReader(f)]
    seen = {norm_key(r["text"]) for r in base}
    new: List[Row] = []
    for r in kept:
        key = norm_key(r["text"])
        if key in seen:
            stats["duplicate"] += 1
        else:
            seen.add(key)
            new.append(r)
    new, stats["near_eval_dropped"] = drop_near_eval(new, eval_texts())
    return base + new, stats


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--candidates", default=None, help="write the CheezOne zh pool to audit")
    args = parser.parse_args()

    if args.candidates:
        pool = cheezone_zh_pool()
        with open(args.candidates, "w", encoding="utf-8") as f:
            for r in pool:
                f.write(json.dumps(r, ensure_ascii=False) + "\n")
        print(f"pool {len(pool)} {dict(Counter((r['category'], r['label']) for r in pool))}")
        return

    rows, stats = build()
    with OUT.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=FIELDS)
        writer.writeheader()
        writer.writerows(rows)
    labels = Counter(r["label"] for r in rows)
    added = Counter((r["source"], r["label"]) for r in rows if r["source"] in LICENSES)
    lines = [
        "# dataset_v4_1.csv",
        "",
        "Generated by `scripts/build_classifier_data_v4_1.py`: every row of `dataset_v3_1.csv`",
        "(see `NOTICE_v3_1.md`) plus audited rows from the sources below (revisions pinned in",
        "`build_classifier_data_v4.py` and `build_classifier_data_v3.py`). Rows were sampled",
        "with fixed seeds, filtered by the label audits (`classifier_v4_audit.jsonl`,",
        "`classifier_v4_1_audit.jsonl`) and by similarity to the evaluation sets; texts are",
        "otherwise unchanged.",
        "",
        "| source | license | attack | benign |",
        "|---|---|---:|---:|",
        *[f"| `{s}` | {lic} | {added[(s, '1')]} | {added[(s, '0')]} |"
          for s, lic in LICENSES.items()],
        "",
        f"Rows: {len(rows)} (attack {labels['1']} / benign {labels['0']}); "
        f"build stats: {dict(sorted(stats.items()))}",
        "",
        "## Length balance (characters)",
        "",
        *length_table(rows),
        "",
    ]
    NOTICE.write_text("\n".join(lines), encoding="utf-8")
    print(f"wrote {OUT.relative_to(ROOT)} rows={len(rows)} {dict(labels)} {dict(stats)}")


if __name__ == "__main__":
    main()
