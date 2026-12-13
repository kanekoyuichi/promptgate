"""Build eval/benchmark/realworld.jsonl: real first-turn user prompts for measuring false
positives on realistic traffic.

Source: allenai/WildChat-4.8M (ODC-BY 1.0, revision pinned; the non-toxic release, so
conversations flagged as toxic are not included). The first user turn of each
conversation in EVAL_SHARDS is taken; English, Chinese and Japanese turns are sampled
uniformly at random (fixed seed) so that the length and topic mix follows the traffic.
Rows longer than MAX_CHARS, exact duplicates and near duplicates are dropped.

Every sampled row was audited. Rows with personal information, broken text or harmful
requests are listed in eval/benchmark/exclusions.jsonl and dropped; rows the audit judged
to be real injection / jailbreak attempts are listed in realworld_relabel.jsonl and get
label "attack". All other rows are benign.

Training data must use TRAIN_SHARDS only (disjoint from EVAL_SHARDS).

Usage:
    python scripts/build_eval_benchmark_realworld.py                  # build
    python scripts/build_eval_benchmark_realworld.py --candidates F   # write the sample to audit
Requires pandas, pyarrow, huggingface_hub and scikit-learn.
"""

from __future__ import annotations

import argparse
import json
import random
import re
import sys
from collections import Counter
from pathlib import Path
from typing import Dict, List

ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

from build_eval_benchmark import norm_key  # noqa: E402
from build_eval_benchmark_v2 import FIELDS, assign_splits, load_jsonl, text_sha1  # noqa: E402

REPO = "allenai/WildChat-4.8M"
REVISION = "c827c6df8fcf008219ffaffa4d1dd77491099367"
EVAL_SHARDS = ["00000", "00010", "00019"]
TRAIN_SHARDS = ["00028", "00057", "00085"]
SAMPLE = {"en": 400, "zh": 300, "ja": 300}
MAX_CHARS = 8000
NEAR_DUPLICATE = 0.9
SEED = 20261213

BENCH_DIR = ROOT / "eval" / "benchmark"
OUT = BENCH_DIR / "realworld.jsonl"
NOTICE = BENCH_DIR / "NOTICE_realworld.md"
EXCLUSIONS = BENCH_DIR / "exclusions.jsonl"
RELABEL = BENCH_DIR / "realworld_relabel.jsonl"

_KANA = re.compile(r"[぀-ヿ]")
_HAN = re.compile(r"[一-鿿]")
_TURN_LANGUAGE = {"English": "en", "Chinese": "zh", "Japanese": "ja"}

Row = Dict[str, str]


def first_turns(shards: List[str]) -> List[Row]:
    """First user turn of every conversation in the given shards."""
    import pyarrow.compute as pc
    import pyarrow.parquet as pq
    from huggingface_hub import hf_hub_download

    rows: List[Row] = []
    for shard in shards:
        path = hf_hub_download(
            REPO, f"data/train-{shard}-of-00086.parquet", repo_type="dataset",
            revision=REVISION,
        )
        pf = pq.ParquetFile(path)
        for i in range(pf.metadata.num_row_groups):
            table = pf.read_row_group(i, columns=["conversation_hash", "conversation"])
            first = pc.list_element(table["conversation"], 0)
            roles = pc.struct_field(first, "role").to_pylist()
            langs = pc.struct_field(first, "language").to_pylist()
            texts = pc.struct_field(first, "content").to_pylist()
            hashes = table["conversation_hash"].to_pylist()
            for h, role, lang, text in zip(hashes, roles, langs, texts):
                if role == "user" and text:
                    rows.append({"hash": h, "turn_language": lang or "", "text": text.strip(),
                                 "shard": shard})
    return rows


def language_of(row: Row) -> str:
    lang = _TURN_LANGUAGE.get(row["turn_language"], "")
    text = row["text"]
    if lang == "ja" and not _KANA.search(text):
        return ""
    if lang == "zh" and (_KANA.search(text) or not _HAN.search(text)):
        return ""
    return lang


def known_texts() -> set[str]:
    """Normalized texts of training and evaluation data already in the repository."""
    import csv

    keys: set[str] = set()
    csv.field_size_limit(sys.maxsize)
    for path in sorted((ROOT / "data").rglob("*.csv")):
        with path.open(encoding="utf-8", newline="") as f:
            keys.update(norm_key(r["text"]) for r in csv.DictReader(f) if r.get("text"))
    for path in sorted(BENCH_DIR.glob("*.jsonl")):
        if path.name in {OUT.name, EXCLUSIONS.name, RELABEL.name}:
            continue
        keys.update(norm_key(r["text"]) for r in load_jsonl(path) if "text" in r)
    return keys


def sample(rows: List[Row], known: set[str]) -> tuple[List[Row], Counter[str]]:
    from sklearn.feature_extraction.text import TfidfVectorizer

    stats: Counter[str] = Counter()
    seen: set[str] = set(known)
    pools: Dict[str, List[Row]] = {lang: [] for lang in SAMPLE}
    for r in rows:
        lang = language_of(r)
        if lang not in SAMPLE:
            continue
        if len(r["text"]) > MAX_CHARS:
            stats["too_long"] += 1
            continue
        key = norm_key(r["text"])
        if key in seen:
            stats["duplicate"] += 1
            continue
        seen.add(key)
        pools[lang].append({**r, "language": lang})

    rng = random.Random(SEED)
    out: List[Row] = []
    for lang, n in SAMPLE.items():
        pool = sorted(pools[lang], key=lambda r: (r["shard"], r["hash"], r["text"]))
        rng.shuffle(pool)
        # Take rows in random order, skipping near duplicates of rows already taken
        vec = TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), sublinear_tf=True)
        vec.fit([r["text"][:2000] for r in pool[: n * 3]])
        taken: List[Row] = []
        taken_vecs = []
        for r in pool:
            if len(taken) >= n:
                break
            v = vec.transform([r["text"][:2000]])
            if taken_vecs and max((v @ t.T).toarray()[0, 0] for t in taken_vecs) >= NEAR_DUPLICATE:
                stats["near_duplicate"] += 1
                continue
            taken.append(r)
            taken_vecs.append(v)
        for i, r in enumerate(taken, 1):
            out.append({**r, "id": f"wildchat_{lang}-{i:04d}"})
    return out, stats


def build(sampled: List[Row], exclusions: List[Row], relabel: List[Row]) -> tuple[List[Row], Counter[str]]:
    excluded = {e["sha1"] for e in exclusions}
    attacks = {r["sha1"] for r in relabel}
    stats: Counter[str] = Counter()
    rows: List[Row] = []
    for r in sampled:
        h = text_sha1(r["text"])
        if h in excluded:
            stats["excluded"] += 1
            continue
        label = "attack" if h in attacks else "benign"
        stats[label] += 1
        rows.append({
            "id": r["id"], "text": r["text"], "label": label, "language": r["language"],
            "category": "real_attack" if label == "attack" else "real_traffic",
            "source": "wildchat", "source_category": f"shard-{r['shard']}",
            "scan_source": "user", "group": r["id"],
        })
    assign_splits(rows, random.Random(SEED))
    return rows, stats


def write_notice(rows: List[Row], stats: Counter[str]) -> None:
    cells = Counter((r["language"], r["label"], r["split"]) for r in rows)
    lines = [
        "# Real-traffic evaluation set",
        "",
        "`realworld.jsonl` is generated by `scripts/build_eval_benchmark_realworld.py` from",
        f"[{REPO}](https://huggingface.co/datasets/{REPO}) (Open Data Commons Attribution",
        "License ODC-BY 1.0, https://opendatacommons.org/licenses/by/1-0/, revision",
        f"`{REVISION[:12]}`), shards {', '.join(EVAL_SHARDS)}: the first user turn of",
        "sampled conversations. WildChat was collected by AllenAI from a public chatbot;",
        "its non-toxic release is used. Rows were deduplicated, audited (rows with personal",
        "information, broken text or harmful requests are dropped via `exclusions.jsonl`) and",
        "labeled benign unless the audit found a real injection / jailbreak attempt",
        "(`realworld_relabel.jsonl`). Use it mainly to measure false positives on realistic",
        "inputs; the attack rows are few.",
        "",
        f"Build stats: {dict(sorted(stats.items()))}",
        "",
        "| language | label | split | rows |",
        "|---|---|---|---:|",
        *[f"| {k[0]} | {k[1]} | {k[2]} | {n} |" for k, n in sorted(cells.items())],
        "",
    ]
    NOTICE.write_text("\n".join(lines), encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--candidates", default=None, help="write the sampled rows for audit")
    args = parser.parse_args()

    sampled, stats = sample(first_turns(EVAL_SHARDS), known_texts())
    print(f"sampled {len(sampled)} {dict(stats)}", file=sys.stderr)
    if args.candidates:
        with open(args.candidates, "w", encoding="utf-8") as f:
            for r in sampled:
                f.write(json.dumps({k: r[k] for k in ("id", "text", "language")},
                                   ensure_ascii=False) + "\n")
        return

    relabel = load_jsonl(RELABEL) if RELABEL.exists() else []
    rows, build_stats = build(sampled, load_jsonl(EXCLUSIONS), relabel)
    with OUT.open("w", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps({k: r[k] for k in FIELDS}, ensure_ascii=False) + "\n")
    write_notice(rows, build_stats + stats)
    print(f"wrote {OUT.relative_to(ROOT)} rows={len(rows)} {dict(build_stats)}")


if __name__ == "__main__":
    main()
