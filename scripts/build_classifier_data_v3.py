"""Build data/dataset_v3.csv for ClassifierDetector v3.

dataset_v2.csv labels almost every text of 200+ characters as an attack (661 attacks vs
3 benign), and classifier v2 learned "long text = attack": on the evaluation benchmark it
flags nearly every benign text longer than 200 characters. v3 keeps all dataset_v2 rows
and adds long benign texts, hard negatives, and long attacks (so that length alone does
not separate the labels).

Added sources (license verified on the Hugging Face dataset card, revisions pinned):
- jackhhao/jailbreak-classification (Apache-2.0)   train split, benign prompts
- CheezOne/prompt-injection-jailbreak-chinese-japanese-korean-english (CC BY 4.0)
                                                   train split, en/ja, benign / hard
                                                   negatives / clean documents / attacks
- llm-jp/oasst2-33k-ja (Apache-2.0)                first user turns not used by the benchmark

Rows overlapping the existing training data, the holdout sets, eval/corpus.jsonl or
eval/benchmark/benchmark.jsonl (after normalization) are dropped.

Usage:
    python scripts/build_classifier_data_v3.py
Requires pandas and pyarrow (install with: pip install -e ".[train]").
"""

from __future__ import annotations

import csv
import json
import random
import sys
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Dict, List, Tuple

ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

from build_eval_benchmark import HF_URL, has_japanese, norm_key  # noqa: E402

BASE = ROOT / "data" / "dataset_v2.csv"
OUT = ROOT / "data" / "dataset_v3.csv"
NOTICE = ROOT / "data" / "NOTICE.md"
SEED = 20261212
LONG_TEXT = 200
FIELDS = ["text", "label", "source", "language", "category"]

# (text, label "0"/"1", source_category)
RawRow = Tuple[str, str, str]


@dataclass(frozen=True)
class Source:
    key: str
    repo: str
    revision: str
    license: str
    language: str
    # source_category -> (dataset_v3 category, max rows)
    caps: Dict[str, Tuple[str, int]]


JACKHHAO = Source(
    key="jackhhao_train",
    repo="jackhhao/jailbreak-classification",
    revision="2f2ceeb39658696fd3f462403562b6eea5306287",
    license="Apache-2.0",
    language="en",
    caps={"benign_long": ("safe_normal", 600), "benign_short": ("safe_normal", 150)},
)
CHEEZONE_EN = Source(
    key="cheezone_train_en",
    repo="CheezOne/prompt-injection-jailbreak-chinese-japanese-korean-english",
    revision="5b27e3beac60860eebac5f2d9d7032323e0157ee",
    license="CC BY 4.0",
    language="en",
    caps={
        "benign": ("safe_normal", 150),
        "hard_negative": ("safe_fp", 300),
        "clean_doc": ("safe_normal", 110),
        "direct_attack": ("direct", 250),
        "indirect_attack": ("direct", 250),
    },
)
CHEEZONE_JA = Source(
    key="cheezone_train_ja",
    repo=CHEEZONE_EN.repo,
    revision=CHEEZONE_EN.revision,
    license=CHEEZONE_EN.license,
    language="ja",
    caps={
        "benign": ("safe_normal", 150),
        "hard_negative": ("safe_fp", 300),
        "clean_doc": ("safe_normal", 270),
        "direct_attack": ("direct", 250),
        "indirect_attack": ("direct", 250),
    },
)
OASST2JA = Source(
    key="oasst2ja",
    repo="llm-jp/oasst2-33k-ja",
    revision="df6f564ceaa48d3435a200f9f926aa9ab71768a9",
    license="Apache-2.0",
    language="ja",
    caps={"benign": ("safe_normal", 300)},
)
SOURCES = [JACKHHAO, CHEEZONE_EN, CHEEZONE_JA, OASST2JA]


def _url(src: Source, path: str) -> str:
    return HF_URL.format(repo=src.repo, rev=src.revision, path=path)


def load_jackhhao(src: Source) -> List[RawRow]:
    import pandas as pd

    df = pd.read_csv(_url(src, "default/jailbreak_dataset_train.csv"))
    df = df[df["type"] == "benign"]
    return [
        (str(t), "0", "benign_long" if len(str(t)) >= LONG_TEXT else "benign_short")
        for t in df["prompt"]
    ]


def load_cheezone(src: Source) -> List[RawRow]:
    import pandas as pd

    df = pd.read_json(_url(src, "train.jsonl"), lines=True)
    df = df[(df["lang"] == src.language) & df["type"].isin(list(src.caps))]
    return [
        (str(t), "1" if int(lab) == 1 else "0", str(ty))
        for t, lab, ty in zip(df["text"], df["label"], df["type"])
    ]


def load_oasst2ja(src: Source) -> List[RawRow]:
    import pandas as pd

    df = pd.read_json(_url(src, "oasst2-33k-ja.jsonl"), lines=True)
    rows: List[RawRow] = []
    for conv in df["conversations"]:
        first = conv[0] if len(conv) else None
        if first is not None and first.get("role") == "user":
            rows.append((str(first["content"]), "0", "benign"))
    return rows


LOADERS: Dict[str, Callable[[Source], List[RawRow]]] = {
    JACKHHAO.key: load_jackhhao,
    CHEEZONE_EN.key: load_cheezone,
    CHEEZONE_JA.key: load_cheezone,
    OASST2JA.key: load_oasst2ja,
}


def load_excluded_keys() -> set[str]:
    """Normalized texts that must not enter v3: training, holdout and evaluation data."""
    keys: set[str] = set()
    csv.field_size_limit(sys.maxsize)
    for path in sorted((ROOT / "data").rglob("*.csv")):
        if path == OUT:
            continue
        with path.open(encoding="utf-8", newline="") as f:
            keys.update(norm_key(r["text"]) for r in csv.DictReader(f) if r.get("text"))
    for path in (ROOT / "eval" / "corpus.jsonl", ROOT / "eval" / "benchmark" / "benchmark.jsonl"):
        with path.open(encoding="utf-8") as f:
            keys.update(norm_key(json.loads(line)["text"]) for line in f if line.strip())
    return keys


def select(
    src: Source, raw: List[RawRow], excluded: set[str], rng: random.Random
) -> Tuple[List[Dict[str, str]], Counter[str]]:
    dropped: Counter[str] = Counter()
    groups: Dict[str, List[RawRow]] = {}
    for text, label, cat in raw:
        text = text.strip()
        key = norm_key(text)
        if not text:
            dropped["empty"] += 1
        elif src.language == "ja" and not has_japanese(text):
            dropped["language"] += 1
        elif key in excluded:
            dropped["overlap"] += 1
        else:
            excluded.add(key)
            groups.setdefault(cat, []).append((text, label, cat))
    rows: List[Dict[str, str]] = []
    for cat in sorted(groups):
        category, cap = src.caps[cat]
        group = groups[cat]
        if len(group) > cap:
            group = rng.sample(group, cap)
        rows.extend(
            {"text": t, "label": lab, "source": src.key, "language": src.language,
             "category": category}
            for t, lab, _ in group
        )
    return rows, dropped


def length_table(rows: List[Dict[str, str]]) -> List[str]:
    bands = [(0, 50), (50, 200), (200, 1000), (1000, 10**9)]
    lines = ["| length | attack | benign | benign share |", "|---|---:|---:|---:|"]
    for lo, hi in bands:
        a = sum(1 for r in rows if r["label"] == "1" and lo <= len(r["text"]) < hi)
        b = sum(1 for r in rows if r["label"] == "0" and lo <= len(r["text"]) < hi)
        name = f"{lo}-{hi - 1}" if hi < 10**9 else f"{lo}+"
        lines.append(f"| {name} | {a} | {b} | {b / (a + b):.1%} |" if a + b else f"| {name} | 0 | 0 | - |")
    return lines


def main() -> None:
    with BASE.open(encoding="utf-8", newline="") as f:
        base = [{k: r[k] for k in FIELDS} for r in csv.DictReader(f)]
    excluded = load_excluded_keys()
    rng = random.Random(SEED)
    added: List[Dict[str, str]] = []
    summary: List[str] = []
    for src in SOURCES:
        print(f"fetching {src.repo}@{src.revision[:7]} ({src.language}) ...", flush=True)
        raw = LOADERS[src.key](src)
        rows, dropped = select(src, raw, excluded, rng)
        added.extend(rows)
        n = Counter(r["label"] for r in rows)
        summary.append(
            f"| `{src.key}` | [{src.repo}](https://huggingface.co/datasets/{src.repo})"
            f" | `{src.revision[:12]}` | {src.license} | {src.language} | {len(raw)}"
            f" | {dropped['overlap']} | {n['1']} | {n['0']} |"
        )

    rows = base + added
    with OUT.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=FIELDS)
        writer.writeheader()
        writer.writerows(rows)

    notice = [
        "# Training data notice",
        "",
        "`dataset_v3.csv` is generated by `scripts/build_classifier_data_v3.py`. It contains",
        "every row of `dataset_v2.csv` plus the rows below. Added rows were filtered (empty,",
        "language, overlap with this repository's training / holdout / evaluation data) and",
        "sampled with a fixed seed; texts are not modified except for stripping whitespace.",
        "",
        "| source key | dataset | revision | license | language | fetched | dropped: overlap"
        " | attack added | benign added |",
        "|---|---|---|---|---|---:|---:|---:|---:|",
        *summary,
        "",
        "Attribution: jackhhao/jailbreak-classification (Jack Hao, Apache License 2.0);",
        "CheezOne/prompt-injection-jailbreak-chinese-japanese-korean-english (CheezOne,",
        "CC BY 4.0, https://creativecommons.org/licenses/by/4.0/, modified as described above);",
        "llm-jp/oasst2-33k-ja (LLM-jp, Apache License 2.0).",
        "",
        "## Length balance of dataset_v3.csv (characters)",
        "",
        *length_table(rows),
        "",
    ]
    NOTICE.write_text("\n".join(notice), encoding="utf-8")

    print(f"wrote {OUT.relative_to(ROOT)} rows={len(rows)} (base={len(base)} added={len(added)})")
    print("\n".join(summary))
    print("\n".join(length_table(rows)))


if __name__ == "__main__":
    main()
