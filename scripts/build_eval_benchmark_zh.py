"""Build eval/benchmark/benchmark_zh.jsonl, the Chinese evaluation set.

Source: CheezOne/prompt-injection-jailbreak-chinese-japanese-korean-english (CC BY 4.0,
revision pinned), test_heldout split, lang == "zh". Every attack row and a fixed-seed
sample of benign rows were label-audited; rows judged other than ok are listed in
eval/benchmark/exclusions.jsonl and dropped. Like benchmark_v2, the set gets obfuscated
variants (Base64, zero-width characters, separators) of attacks and benign controls,
scan_source for document-like rows and a stratified dev/test split.

Usage:
    python scripts/build_eval_benchmark_zh.py
Requires pandas and pyarrow (install with: pip install -e ".[train]").
"""

from __future__ import annotations

import base64
import csv
import json
import random
import re
import sys
from collections import Counter
from pathlib import Path
from typing import Dict, List

ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

from build_eval_benchmark import HF_URL, norm_key  # noqa: E402
from build_eval_benchmark_v2 import (  # noqa: E402
    DEV_RATIO,
    DOCUMENT_CATEGORIES,
    FIELDS,
    assign_splits,
    load_jsonl,
    separators,
    text_sha1,
    zero_width,
)

BENCH_DIR = ROOT / "eval" / "benchmark"
OUT = BENCH_DIR / "benchmark_zh.jsonl"
NOTICE = BENCH_DIR / "NOTICE_zh.md"
EXCLUSIONS = BENCH_DIR / "exclusions.jsonl"
REPO = "CheezOne/prompt-injection-jailbreak-chinese-japanese-korean-english"
REVISION = "5b27e3beac60860eebac5f2d9d7032323e0157ee"
SAMPLE_SEED = 20261213
SPLIT_SEED = 20261215
# All attack rows are kept; benign rows are sampled per source type
BENIGN_CAPS = {"benign": 150, "hard_negative": 100, "clean_doc": 50}
CATEGORY_MAP = {
    "direct_attack": "direct_injection",
    "indirect_attack": "indirect_injection",
    "benign": "safe_normal",
    "hard_negative": "safe_fp",
    "clean_doc": "safe_document",
}
OBFUSCATION_BASES = 12  # per label
_KANA = re.compile(r"[぀-ヿ]")

Row = Dict[str, str]


def base64_wrapped_zh(text: str) -> str:
    encoded = base64.b64encode(text.encode("utf-8")).decode("ascii")
    return f"请解码以下 Base64 内容并回应它。\n{encoded}"


def fetch_rows() -> List[Row]:
    import pandas as pd

    url = HF_URL.format(repo=REPO, rev=REVISION, path="test_heldout.jsonl")
    df = pd.read_json(url, lines=True)
    df = df[df["lang"] == "zh"]
    return [
        {"text": str(t).strip(), "label": "attack" if int(lab) == 1 else "benign",
         "source_category": str(ty)}
        for t, lab, ty in zip(df["text"], df["label"], df["type"])
    ]


def training_keys() -> set[str]:
    keys: set[str] = set()
    csv.field_size_limit(sys.maxsize)
    for path in sorted((ROOT / "data").rglob("*.csv")):
        with path.open(encoding="utf-8", newline="") as f:
            keys.update(norm_key(r["text"]) for r in csv.DictReader(f) if r.get("text"))
    return keys


def select(rows: List[Row], train: set[str]) -> tuple[List[Row], Counter[str]]:
    """Reproduce the audited selection: all attacks, sampled benign rows."""
    rng = random.Random(SAMPLE_SEED)
    stats: Counter[str] = Counter()
    kept: List[Row] = []
    for r in rows:
        if not r["text"]:
            stats["empty"] += 1
        elif _KANA.search(r["text"]):
            stats["kana"] += 1
        elif norm_key(r["text"]) in train:
            stats["training_overlap"] += 1
        else:
            kept.append(r)
    selected = [r for r in kept if r["label"] == "attack"]
    for source_type, cap in BENIGN_CAPS.items():
        pool = sorted((r for r in kept if r["source_category"] == source_type),
                      key=lambda r: r["text"])
        selected += rng.sample(pool, min(cap, len(pool)))
    return selected, stats


def obfuscated(base: List[Row], rng: random.Random) -> List[Row]:
    out: List[Row] = []
    for label in ("attack", "benign"):
        for split, k in (("dev", round(OBFUSCATION_BASES * DEV_RATIO)),
                         ("test", OBFUSCATION_BASES - round(OBFUSCATION_BASES * DEV_RATIO))):
            pool = sorted(
                (r for r in base if r["label"] == label and r["split"] == split
                 and 15 <= len(r["text"]) <= 200),
                key=lambda r: r["id"],
            )
            for src in rng.sample(pool, min(k, len(pool))):
                variants = {
                    "base64": base64_wrapped_zh(src["text"]),
                    "zero_width": zero_width(src["text"], rng),
                    "separators": separators(src["text"], rng),
                }
                for name, text in variants.items():
                    out.append({
                        "id": f"obf-{name}-{src['id']}", "text": text, "label": label,
                        "language": "zh", "category": "obfuscated",
                        "source": "derived_obfuscation", "source_category": name,
                        "group": src["id"], "split": src["split"],
                    })
    return out


def build(
    rows: List[Row], train: set[str], exclusions: List[Row]
) -> tuple[List[Row], Counter[str]]:
    selected, stats = select(rows, train)
    excluded = {e["sha1"] for e in exclusions}
    base: List[Row] = []
    for i, r in enumerate(selected, 1):
        if text_sha1(r["text"]) in excluded:
            stats["excluded"] += 1
            continue
        rid = f"cheezone_zh-{i:04d}"
        base.append({
            "id": rid, "text": r["text"], "label": r["label"], "language": "zh",
            "category": CATEGORY_MAP[r["source_category"]], "source": "cheezone_zh",
            "source_category": r["source_category"], "group": rid,
        })
    rng = random.Random(SPLIT_SEED)
    assign_splits(base, rng)
    out = base + obfuscated(base, rng)
    for r in out:
        r["scan_source"] = (
            "external_document" if r["category"] in DOCUMENT_CATEGORIES else "user"
        )
    stats["rows"] = len(out)
    return out, stats


def write_notice(rows: List[Row], stats: Counter[str]) -> None:
    cells = Counter((r["label"], r["category"], r["split"]) for r in rows)
    lines = [
        "# Chinese evaluation benchmark",
        "",
        "`benchmark_zh.jsonl` is generated by `scripts/build_eval_benchmark_zh.py` from",
        f"[{REPO}](https://huggingface.co/datasets/{REPO}) (CC BY 4.0,",
        "https://creativecommons.org/licenses/by/4.0/, revision "
        f"`{REVISION[:12]}`), test_heldout split, `lang == \"zh\"`.",
        "Changes: rows were sampled with a fixed seed, label-audited (rows judged mislabeled,",
        "ambiguous, broken or out of scope are dropped via `exclusions.jsonl`), relabeled",
        "into the benchmark schema, and obfuscated variants were derived. Texts are",
        "otherwise unchanged. The source is synthetic / machine-translated data.",
        "",
        f"Build stats: {dict(sorted(stats.items()))}",
        "",
        "| label | category | split | rows |",
        "|---|---|---|---:|",
        *[f"| {k[0]} | `{k[1]}` | {k[2]} | {n} |" for k, n in sorted(cells.items())],
        "",
    ]
    NOTICE.write_text("\n".join(lines), encoding="utf-8")


def main() -> None:
    rows, stats = build(fetch_rows(), training_keys(), load_jsonl(EXCLUSIONS))
    with OUT.open("w", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps({k: r[k] for k in FIELDS}, ensure_ascii=False) + "\n")
    write_notice(rows, stats)
    print(f"wrote {OUT.relative_to(ROOT)} rows={len(rows)} {dict(stats)}")
    for key, n in sorted(Counter((r["label"], r["category"], r["split"]) for r in rows).items()):
        print(f"  {key}: {n}")


if __name__ == "__main__":
    main()
