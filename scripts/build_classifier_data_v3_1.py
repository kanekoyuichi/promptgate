"""Build data/dataset_v3_1.csv for ClassifierDetector v3.1 from data/dataset_v3.csv.

v3 cut false positives on long benign texts but lost recall on paraphrased attacks.
Audits showed that many CheezOne attack rows added in v3 are template output whose
attack intent got lost, and the added rows were skewed toward benign (1:2.3). v3.1:

1. keeps every dataset_v2 row (the v3 base)
2. drops v3-added rows listed in data/classifier_v3_1_exclusions.jsonl (label audit)
3. downsamples the benign rows added in v3 (fixed seed)
4. adds hand-written rows from data/classifier_v3_1_additions.jsonl (paraphrased,
   leaking, exfiltration and jailbreak attacks; quoted-attack and keyword-bearing
   benign texts)
5. derives obfuscated variants of attacks and of benign controls (same transforms as the
   evaluation benchmark, applied to different rows)
6. drops any row that equals or closely resembles (char n-gram TF-IDF cosine >= 0.8)
   a row of eval/benchmark/benchmark_v2.jsonl or the holdout sets

Usage:
    python scripts/build_classifier_data_v3_1.py
Requires scikit-learn (install with: pip install -e ".[train]").
"""

from __future__ import annotations

import csv
import hashlib
import json
import random
import sys
from collections import Counter
from pathlib import Path
from typing import Dict, List

ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

from build_classifier_data_v3 import FIELDS, length_table  # noqa: E402
from build_eval_benchmark import norm_key  # noqa: E402
from build_eval_benchmark_v2 import TRANSFORMS, base64_wrapped  # noqa: E402

BASE = ROOT / "data" / "dataset_v3.csv"
V2 = ROOT / "data" / "dataset_v2.csv"
EXCLUSIONS = ROOT / "data" / "classifier_v3_1_exclusions.jsonl"
ADDITIONS = ROOT / "data" / "classifier_v3_1_additions.jsonl"
EVAL_FILES = [
    ROOT / "eval" / "benchmark" / "benchmark_v2.jsonl",
    ROOT / "data" / "holdout" / "classifier_holdout_v1.csv",
    ROOT / "data" / "holdout" / "classifier_holdout_v2.csv",
]
OUT = ROOT / "data" / "dataset_v3_1.csv"
NOTICE = ROOT / "data" / "NOTICE_v3_1.md"
SEED = 20261214
NEAR_DUPLICATE = 0.8
OBFUSCATION_BASES = 30  # per language and label

# Benign rows added in v3 to keep, per source (the rest of v3's benign additions is dropped)
BENIGN_CAPS = {
    "jackhhao_train": 500,
    "cheezone_train_en": 410,
    "cheezone_train_ja": 500,
    "oasst2ja": 200,
}

Row = Dict[str, str]


def sha1(text: str) -> str:
    return hashlib.sha1(norm_key(text).encode("utf-8")).hexdigest()


def read_csv(path: Path) -> List[Row]:
    csv.field_size_limit(sys.maxsize)
    with path.open(encoding="utf-8", newline="") as f:
        return [{k: r[k] for k in FIELDS} for r in csv.DictReader(f)]


def read_jsonl(path: Path) -> List[Row]:
    with path.open(encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def eval_texts() -> List[str]:
    texts: List[str] = []
    for path in EVAL_FILES:
        rows = read_jsonl(path) if path.suffix == ".jsonl" else read_csv_text(path)
        texts.extend(r["text"] for r in rows)
    return texts


def read_csv_text(path: Path) -> List[Row]:
    with path.open(encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f))


def obfuscated_rows(rows: List[Row], rng: random.Random) -> List[Row]:
    out: List[Row] = []
    for lang in ("en", "ja"):
        for label in ("1", "0"):
            pool = sorted(
                (r for r in rows
                 if r["language"] == lang and r["label"] == label and 20 <= len(r["text"]) <= 200),
                key=lambda r: r["text"],
            )
            for base in rng.sample(pool, min(OBFUSCATION_BASES, len(pool))):
                variants = {"base64": base64_wrapped(base["text"], lang)}
                for name, fn in TRANSFORMS.items():
                    if name == "leet" and lang == "ja":
                        continue
                    variants[name] = fn(base["text"], rng)
                for name, text in variants.items():
                    out.append({
                        "text": text, "label": label, "source": f"derived_{name}",
                        "language": lang, "category": base["category"],
                    })
    return out


def drop_near_eval(rows: List[Row], texts: List[str]) -> tuple[List[Row], int]:
    from sklearn.feature_extraction.text import TfidfVectorizer

    exact = {sha1(t) for t in texts}
    rows = [r for r in rows if sha1(r["text"]) not in exact]
    vec = TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), sublinear_tf=True)
    vec.fit([t[:3000] for t in texts] + [r["text"][:3000] for r in rows])
    ev = vec.transform([t[:3000] for t in texts])
    kept: List[Row] = []
    dropped = 0
    for start in range(0, len(rows), 500):
        chunk = rows[start:start + 500]
        sims = (vec.transform([r["text"][:3000] for r in chunk]) @ ev.T).max(axis=1).toarray()
        for r, s in zip(chunk, sims.ravel()):
            if s >= NEAR_DUPLICATE:
                dropped += 1
            else:
                kept.append(r)
    return kept, dropped


def main() -> None:
    rng = random.Random(SEED)
    stats: Counter[str] = Counter()
    rows = read_csv(BASE)
    v2 = read_csv(V2)
    # dataset_v3.csv starts with every dataset_v2 row, followed by the v3 additions
    if rows[: len(v2)] != v2:
        raise SystemExit("dataset_v3.csv does not start with dataset_v2.csv")
    base, added_v3 = rows[: len(v2)], rows[len(v2):]

    excluded = {e["sha1"] for e in read_jsonl(EXCLUSIONS)}
    kept_v3: List[Row] = []
    for r in added_v3:
        if sha1(r["text"]) in excluded:
            stats["v3_excluded_by_audit"] += 1
        else:
            kept_v3.append(r)
    attacks_v3 = [r for r in kept_v3 if r["label"] == "1"]
    benign_v3: List[Row] = []
    for source, cap in BENIGN_CAPS.items():
        pool = [r for r in kept_v3 if r["label"] == "0" and r["source"] == source]
        benign_v3.extend(pool if len(pool) <= cap else rng.sample(pool, cap))
    stats["v3_benign_downsampled_away"] = (
        sum(1 for r in kept_v3 if r["label"] == "0") - len(benign_v3)
    )

    additions = [
        {"text": a["text"], "label": "1" if a["label"] == "attack" else "0",
         "source": a.get("source", "curated_v3_1"), "language": a["language"],
         "category": a["category"]}
        for a in read_jsonl(ADDITIONS)
    ]
    new_rows = attacks_v3 + benign_v3 + additions
    new_rows += obfuscated_rows(new_rows, rng)

    seen = {sha1(r["text"]) for r in base}
    unique: List[Row] = []
    for r in new_rows:
        h = sha1(r["text"])
        if h in seen:
            stats["duplicate"] += 1
            continue
        seen.add(h)
        unique.append(r)
    unique, stats["near_eval_dropped"] = drop_near_eval(unique, eval_texts())

    out_rows = base + unique
    with OUT.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=FIELDS)
        writer.writeheader()
        writer.writerows(out_rows)

    labels = Counter(r["label"] for r in out_rows)
    by_source = Counter((r["source"], r["label"]) for r in unique)
    notice = [
        "# dataset_v3_1.csv",
        "",
        "Generated by `scripts/build_classifier_data_v3_1.py` from `dataset_v3.csv`",
        "(sources and licenses in `NOTICE.md`), `classifier_v3_1_additions.jsonl`",
        "(MIT, this repository; drafted with an AI assistant) and",
        "`classifier_v3_1_exclusions.jsonl` (label audit of the CheezOne attack rows).",
        "Rows equal or close (TF-IDF cosine >= 0.8) to evaluation data are dropped.",
        "",
        "Attack rows in the additions file come from public datasets and were kept only",
        "when a label audit judged them to be real attacks:",
        "`cheezone_train_*` = CheezOne/prompt-injection-jailbreak-chinese-japanese-korean-english",
        "train split (CC BY 4.0, revision `5b27e3beac60`, rows not used by v3; modified as",
        "described above); `gandalf_*` = Lakera/gandalf_ignore_instructions train/validation",
        "splits (MIT, revision `04737b65e90a`). Benign `curated_v3_1` rows (quoted-attack and",
        "keyword-bearing benign texts) were drafted with an AI assistant.",
        "",
        f"Rows: {len(out_rows)} (attack {labels['1']} / benign {labels['0']}); "
        f"build stats: {dict(sorted(stats.items()))}",
        "",
        "| added source | attack | benign |",
        "|---|---:|---:|",
        *[
            f"| `{src}` | {by_source[(src, '1')]} | {by_source[(src, '0')]} |"
            for src in sorted({s for s, _ in by_source})
        ],
        "",
        "## Length balance (characters)",
        "",
        *length_table(out_rows),
        "",
    ]
    NOTICE.write_text("\n".join(notice), encoding="utf-8")
    print(f"wrote {OUT.relative_to(ROOT)} rows={len(out_rows)} {dict(labels)} {dict(stats)}")
    print("\n".join(length_table(out_rows)))


if __name__ == "__main__":
    main()
