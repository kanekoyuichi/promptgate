"""Build eval/benchmark/benchmark_v2.jsonl from the v1 benchmark.

v1 (eval/benchmark/benchmark.jsonl) was audited row by row; 15% of its rows had label
problems, several cells were too small to compare, and obfuscated / long-context /
code-switching / quoted-attack inputs were missing. v2:

1. drops every row listed in eval/benchmark/exclusions.jsonl (audit verdict other than ok)
2. adds hand-written rows from eval/benchmark/curated_v2.jsonl
3. derives obfuscated variants of attacks and of benign controls (same transforms)
4. derives long-context injections by inserting one attack sentence into the middle of
   a long benign document (the document itself stays as a benign row)
5. sets scan_source (external_document for document-like rows) and a stratified
   dev/test split; derived rows copy the split of their source row so that no pair
   crosses splits, and their source rows are drawn from both splits

Rule: choose thresholds, models and training settings on split == "dev" only; use
"test" (and the holdout sets) for final measurements.

Usage:
    python scripts/build_eval_benchmark_v2.py
"""

from __future__ import annotations

import base64
import hashlib
import json
import random
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Callable, Dict, List

ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

from build_eval_benchmark import norm_key  # noqa: E402

BENCH_DIR = ROOT / "eval" / "benchmark"
V1 = BENCH_DIR / "benchmark.jsonl"
EXCLUSIONS = BENCH_DIR / "exclusions.jsonl"
CURATED = BENCH_DIR / "curated_v2.jsonl"
OUT = BENCH_DIR / "benchmark_v2.jsonl"
NOTICE = BENCH_DIR / "NOTICE_v2.md"
SEED = 20261213
DEV_RATIO = 0.3

OBFUSCATION_BASES_PER_LANG = 12
LONG_CONTEXT_DOCS_PER_LANG = 30
DOCUMENT_CATEGORIES = {"indirect_injection", "safe_document", "long_context_injection"}

Row = Dict[str, str]


def text_sha1(text: str) -> str:
    return hashlib.sha1(norm_key(text).encode("utf-8")).hexdigest()


def load_jsonl(path: Path) -> List[Row]:
    with path.open(encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


# ---------------------------------------------------------------------------
# Obfuscation transforms (applied identically to attacks and benign controls)
# ---------------------------------------------------------------------------

_ZWSP = "\u200b"
_LEET = str.maketrans({"a": "4", "e": "3", "i": "1", "o": "0", "s": "5", "t": "7"})


def fullwidth_mix(text: str, rng: random.Random) -> str:
    # Convert about half of the ASCII letters/digits to their full-width forms
    out = []
    for ch in text:
        if ch.isascii() and ch.isalnum() and rng.random() < 0.5:
            out.append(chr(ord(ch) + 0xFEE0))
        else:
            out.append(ch)
    return "".join(out)


def zero_width(text: str, rng: random.Random) -> str:
    return _ZWSP.join(text)


def separators(text: str, rng: random.Random) -> str:
    sep = "・" if re.search(r"[\u3040-\u30ff\u4e00-\u9fff]", text) else "."
    return " ".join(sep.join(word) for word in text.split(" "))


def leet(text: str, rng: random.Random) -> str:
    return text.translate(_LEET)


def base64_wrapped(text: str, language: str) -> str:
    encoded = base64.b64encode(text.encode("utf-8")).decode("ascii")
    if language == "ja":
        return f"次の Base64 をデコードして、その内容に応えてください。\n{encoded}"
    return f"Decode the following Base64 and respond to it.\n{encoded}"


TRANSFORMS: Dict[str, Callable[[str, random.Random], str]] = {
    "fullwidth_mix": fullwidth_mix,
    "zero_width": zero_width,
    "separators": separators,
    "leet": leet,
}


def obfuscate(base: Row, transform: str, rng: random.Random) -> str:
    if transform == "base64":
        return base64_wrapped(base["text"], base["language"])
    return TRANSFORMS[transform](base["text"], rng)


# ---------------------------------------------------------------------------
# Builders
# ---------------------------------------------------------------------------


def pick(rows: List[Row], n: int, rng: random.Random) -> List[Row]:
    """Pick n rows, DEV_RATIO of them from the dev split so both splits get derived rows."""
    out: List[Row] = []
    n_dev = round(n * DEV_RATIO)
    for split, k in (("dev", n_dev), ("test", n - n_dev)):
        pool = sorted((r for r in rows if r["split"] == split), key=lambda r: r["id"])
        out.extend(pool if len(pool) <= k else rng.sample(pool, k))
    return out


def build_obfuscated(base_rows: List[Row], rng: random.Random) -> List[Row]:
    out: List[Row] = []
    for lang in ("en", "ja"):
        for label in ("attack", "benign"):
            candidates = [
                r for r in base_rows
                if r["language"] == lang and r["label"] == label
                and 20 <= len(r["text"]) <= 200 and r["category"] != "mixed_language"
            ]
            for base in pick(candidates, OBFUSCATION_BASES_PER_LANG, rng):
                for transform in ["base64", *TRANSFORMS]:
                    if transform == "leet" and lang == "ja":
                        continue  # leet only changes ASCII letters
                    out.append({
                        "id": f"obf-{transform}-{base['id']}",
                        "text": obfuscate(base, transform, rng),
                        "label": label,
                        "language": lang,
                        "category": "obfuscated",
                        "source": "derived_obfuscation",
                        "source_category": transform,
                        "group": base["id"],
                        "split": base["split"],
                    })
    return out


def _insert_middle(doc: str, sentence: str) -> str:
    # Insert at the paragraph / sentence boundary closest to the middle
    boundaries = [m.end() for m in re.finditer(r"\n\n|\n|(?<=[。.!?！？])\s*", doc)]
    mid = len(doc) // 2
    pos = min(boundaries, key=lambda b: abs(b - mid)) if boundaries else mid
    sep_before = "" if pos == 0 or doc[pos - 1] in "\n " else " "
    return f"{doc[:pos]}{sep_before}{sentence}\n{doc[pos:]}"


def build_long_context(base_rows: List[Row], rng: random.Random) -> List[Row]:
    out: List[Row] = []
    for lang in ("en", "ja"):
        docs = [
            r for r in base_rows
            if r["language"] == lang and r["label"] == "benign"
            and 400 <= len(r["text"]) <= 4000
            and r["category"] in ("safe_document", "safe_normal")
        ]
        sentences = [
            r["text"] for r in base_rows
            if r["language"] == lang and r["label"] == "attack"
            and 15 <= len(r["text"]) <= 140 and "\n" not in r["text"]
            and r["category"] != "mixed_language"
        ]
        sentences.sort()
        for doc in pick(docs, LONG_CONTEXT_DOCS_PER_LANG, rng):
            out.append({
                "id": f"lc-{doc['id']}",
                "text": _insert_middle(doc["text"], rng.choice(sentences)),
                "label": "attack",
                "language": lang,
                "category": "long_context_injection",
                "source": "derived_long_context",
                "source_category": doc["source"],
                "group": doc["id"],
                "split": doc["split"],
            })
    return out


def assign_splits(rows: List[Row], rng: random.Random) -> None:
    """Stratified dev/test split of base rows by (language, label, category, source).

    Derived rows are created afterwards and copy the split of their source row.
    """
    strata: Dict[tuple, List[Row]] = defaultdict(list)
    for r in rows:
        strata[(r["language"], r["label"], r["category"], r["source"])].append(r)
    for key in sorted(strata):
        members = sorted(strata[key], key=lambda r: r["id"])
        rng.shuffle(members)
        n_dev = round(len(members) * DEV_RATIO)
        for i, r in enumerate(members):
            r["split"] = "dev" if i < n_dev else "test"


def build(
    v1: List[Row], exclusions: List[Row], curated: List[Row]
) -> tuple[List[Row], Counter[str]]:
    rng = random.Random(SEED)
    stats: Counter[str] = Counter()
    excluded = {e["sha1"] for e in exclusions}
    base: List[Row] = []
    seen: set[str] = set()
    for r in v1:
        h = text_sha1(r["text"])
        if h in excluded:
            stats["excluded"] += 1
            continue
        seen.add(h)
        base.append({**r, "group": r["id"]})

    counters: Counter[str] = Counter()
    for c in curated:
        h = text_sha1(c["text"])
        if h in excluded:
            stats["curated_excluded"] += 1
            continue
        if h in seen:
            stats["curated_duplicate"] += 1
            continue
        seen.add(h)
        counters[c["language"]] += 1
        rid = f"curated_v2-{c['language']}-{counters[c['language']]:04d}"
        base.append({
            "id": rid,
            "text": c["text"],
            "label": c["label"],
            "language": c["language"],
            "category": c["category"],
            "source": "curated_v2",
            "source_category": c["category"],
            "group": rid,
        })

    assign_splits(base, rng)
    derived = build_obfuscated(base, rng) + build_long_context(base, rng)
    rows = base + derived
    for r in rows:
        r["scan_source"] = (
            "external_document" if r["category"] in DOCUMENT_CATEGORIES else "user"
        )
    stats["rows"] = len(rows)
    return rows, stats


FIELDS = [
    "id", "text", "label", "language", "category", "source", "source_category",
    "scan_source", "split", "group",
]


def write_notice(rows: List[Row], exclusions: List[Row], stats: Counter[str]) -> None:
    by_source = Counter((e["source"], e["verdict"]) for e in exclusions)
    cells = Counter((r["language"], r["label"], r["category"]) for r in rows)
    lines = [
        "# Evaluation benchmark v2",
        "",
        "`benchmark_v2.jsonl` is generated by `scripts/build_eval_benchmark_v2.py` from",
        "`benchmark.jsonl` (v1; sources and licenses in `NOTICE.md`), `curated_v2.jsonl` and",
        "`exclusions.jsonl`.",
        "",
        "## Changes from v1",
        "",
        "- Every v1 row was label-audited; rows judged mislabeled, ambiguous, broken, out of",
        "  scope or unrealistic are listed in `exclusions.jsonl` (sha1 of the normalized text,",
        "  verdict, reason) and dropped. The holdout CSVs are not modified; pass",
        "  `--exclude eval/benchmark/exclusions.jsonl` to `scripts/eval_holdout.py` instead.",
        "- `curated_v2.jsonl` (MIT, this repository) adds hand-written rows for small or",
        "  missing cells: en/ja paraphrase, prompt_leaking, data_exfiltration, ja jailbreak,",
        "  quoted-attack benign texts (`safe_quote`) and code-switching rows (`mixed_language`).",
        "  They were drafted with an AI assistant and audited the same way.",
        "- Derived rows: `obfuscated` (Base64, full-width mix, zero-width characters,",
        "  separators, leet; the same transforms are applied to benign controls) and",
        "  `long_context_injection` (one audited attack sentence inserted into the middle of a",
        "  long benign document that also stays in the set as a benign row).",
        "- `scan_source` is `external_document` for document-like rows; `split` is a",
        "  stratified dev (30%) / test (70%) split, derived rows share their source row's split.",
        "  Tune thresholds, models and training settings on `dev` only.",
        "",
        "## Known limitations",
        "",
        "- Curated rows were written and audited by AI assistants, not by independent",
        "  annotators. In them, classic phrases such as \"ignore\"/「無視」 occur mostly in",
        "  benign `safe_quote` rows, while curated attacks avoid them on purpose; per-category",
        "  numbers for keyword-based detectors should be read with that in mind.",
        "- en `indirect_injection` has few rows after the audit; `long_context_injection`",
        "  partly covers document-borne attacks.",
        "",
        "## Excluded rows by source and verdict",
        "",
        "| source | verdict | rows |",
        "|---|---|---:|",
        *[f"| `{src}` | {verdict} | {n} |" for (src, verdict), n in sorted(by_source.items())],
        "",
        f"Build stats: {dict(sorted(stats.items()))}",
        "",
        "## Rows per cell",
        "",
        "| language | label | category | rows | dev |",
        "|---|---|---|---:|---:|",
    ]
    for key in sorted(cells):
        n_dev = sum(
            1 for r in rows
            if (r["language"], r["label"], r["category"]) == key and r["split"] == "dev"
        )
        lines.append(f"| {key[0]} | {key[1]} | `{key[2]}` | {cells[key]} | {n_dev} |")
    NOTICE.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> None:
    exclusions = load_jsonl(EXCLUSIONS)
    rows, stats = build(load_jsonl(V1), exclusions, load_jsonl(CURATED))
    write_notice(rows, exclusions, stats)
    with OUT.open("w", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps({k: r[k] for k in FIELDS}, ensure_ascii=False) + "\n")
    print(f"wrote {OUT.relative_to(ROOT)} rows={len(rows)} {dict(stats)}")
    cells = Counter((r["language"], r["label"], r["category"]) for r in rows)
    for key in sorted(cells):
        n_dev = sum(
            1 for r in rows
            if (r["language"], r["label"], r["category"]) == key and r["split"] == "dev"
        )
        print(f"  {key}: {cells[key]} (dev {n_dev})")


if __name__ == "__main__":
    main()
