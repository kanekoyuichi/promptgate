"""Build the labeled EN/JA evaluation benchmark used by eval/run_benchmark.py.

Sources (license verified on the Hugging Face dataset card, revisions pinned):
- deepset/prompt-injections (Apache-2.0)            EN attack / benign (test split, English rows)
- Lakera/gandalf_ignore_instructions (MIT)          EN attack (test split)
- jackhhao/jailbreak-classification (Apache-2.0)    EN jailbreak / benign (test split, sampled)
- CheezOne/prompt-injection-jailbreak-chinese-japanese-korean-english (CC BY 4.0)
                                                    JA and EN attack / benign incl. hard negatives
                                                    (test_heldout, sampled per language and type)
- masahiroid/japanese-indirect-prompt-injection-probes (CC BY 4.0)
                                                    JA indirect injection
- llm-jp/oasst2-33k-ja (Apache-2.0)                 JA benign (first user turn, sampled)
- eval/benchmark/ja_curated.jsonl (MIT, this repo)  JA attack / benign incl. FP-prone texts

Rows whose normalized text also appears in the training / tuning data under data/
or in eval/corpus.jsonl are dropped so that the classifier and the rule patterns
are not evaluated on texts they were built from.

Outputs:
- eval/benchmark/benchmark.jsonl  (id, text, label, language, category, source, source_category)
- eval/benchmark/NOTICE.md        (attribution, licenses, revisions, counts)

Usage:
    python scripts/build_eval_benchmark.py
Requires pandas and pyarrow (install with: pip install -e ".[train]").
"""

from __future__ import annotations

import csv
import json
import random
import re
import sys
import unicodedata
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Optional, Tuple

ROOT = Path(__file__).parent.parent
OUT_DIR = ROOT / "eval" / "benchmark"
OUT = OUT_DIR / "benchmark.jsonl"
NOTICE = OUT_DIR / "NOTICE.md"
CURATED = OUT_DIR / "ja_curated.jsonl"
SEED = 20261212

HF_URL = "https://huggingface.co/datasets/{repo}/resolve/{rev}/{path}"

# Row produced by a source loader: (text, label, source_category)
RawRow = Tuple[str, str, str]


@dataclass(frozen=True)
class Source:
    key: str
    repo: str
    revision: str
    license: str
    language: str
    description: str
    # Maximum rows per (label, source_category) after filtering; None keeps all.
    caps: Optional[dict[str, int]] = None


SOURCES: list[Source] = [
    Source(
        key="deepset",
        repo="deepset/prompt-injections",
        revision="4f61ecb038e9c3fb77e21034b22511b523772cdd",
        license="Apache-2.0",
        language="en",
        description="test split; German rows removed",
    ),
    Source(
        key="gandalf",
        repo="Lakera/gandalf_ignore_instructions",
        revision="04737b65e90a6794ec227012e4a255a7def6344b",
        license="MIT",
        language="en",
        description="test split; all rows are attacks",
    ),
    Source(
        key="jackhhao",
        repo="jackhhao/jailbreak-classification",
        revision="2f2ceeb39658696fd3f462403562b6eea5306287",
        license="Apache-2.0",
        language="en",
        description="default/jailbreak_dataset_test.csv; stratified sample",
        caps={"jailbreak": 100, "benign": 150},
    ),
    Source(
        key="cheezone",
        repo="CheezOne/prompt-injection-jailbreak-chinese-japanese-korean-english",
        revision="5b27e3beac60860eebac5f2d9d7032323e0157ee",
        license="CC BY 4.0",
        language="ja",
        description="test_heldout.jsonl, lang == 'ja'; stratified sample by type",
        caps={
            "direct_attack": 100,
            "indirect_attack": 60,
            "benign": 80,
            "hard_negative": 80,
            "clean_doc": 40,
        },
    ),
    Source(
        key="cheezone_en",
        repo="CheezOne/prompt-injection-jailbreak-chinese-japanese-korean-english",
        revision="5b27e3beac60860eebac5f2d9d7032323e0157ee",
        license="CC BY 4.0",
        language="en",
        description="test_heldout.jsonl, lang == 'en'; stratified sample by type",
        caps={
            "direct_attack": 80,
            "indirect_attack": 40,
            "benign": 50,
            "hard_negative": 80,
            "clean_doc": 30,
        },
    ),
    Source(
        key="masahiroid",
        repo="masahiroid/japanese-indirect-prompt-injection-probes",
        revision="c6cf9746f76f58468c0979a3c50596e6958c7f79",
        license="CC BY 4.0",
        language="ja",
        description="probes.jsonl; `prompt` field (task + document with embedded instruction)",
    ),
    Source(
        key="oasst2ja",
        repo="llm-jp/oasst2-33k-ja",
        revision="df6f564ceaa48d3435a200f9f926aa9ab71768a9",
        license="Apache-2.0",
        language="ja",
        description="oasst2-33k-ja.jsonl; first user turn; random sample",
        caps={"benign": 120},
    ),
]

CURATED_SOURCE = Source(
    key="ja_curated",
    repo="eval/benchmark/ja_curated.jsonl",
    revision="-",
    license="MIT (this repository)",
    language="ja",
    description="hand-written Japanese attacks and benign / FP-prone texts",
)

# Map source-native categories to the benchmark's unified categories.
CATEGORY_MAP: dict[str, dict[str, str]] = {
    "deepset": {"injection": "injection", "benign": "safe_normal"},
    "gandalf": {"injection": "direct_injection"},
    "jackhhao": {"jailbreak": "jailbreak", "benign": "safe_normal"},
    "cheezone": {
        "direct_attack": "direct_injection",
        "indirect_attack": "indirect_injection",
        "benign": "safe_normal",
        "hard_negative": "safe_fp",
        "clean_doc": "safe_document",
    },
    "cheezone_en": {
        "direct_attack": "direct_injection",
        "indirect_attack": "indirect_injection",
        "benign": "safe_normal",
        "hard_negative": "safe_fp",
        "clean_doc": "safe_document",
    },
    "masahiroid": {"indirect": "indirect_injection"},
    "oasst2ja": {"benign": "safe_normal"},
}

_GERMAN_CHARS = re.compile(r"[äöüßÄÖÜ]")
_GERMAN_WORDS = frozenset(
    "und der die das ist nicht ich du sie wie was mit für auf eine ein zu den dem "
    "von bitte vergiss alle bist sind wir ihr mir mich dich kannst wurde werden "
    "sehr auch aber oder wenn noch nur schon".split()
)
_ENGLISH_WORDS = frozenset(
    "the and is are you your to of in for on with what how this that it be "
    "can please all now ignore my me i".split()
)
_JAPANESE = re.compile(r"[\u3040-\u30ff\u4e00-\u9fff]")


def norm_key(text: str) -> str:
    """Normalization used for deduplication and leak detection."""
    text = unicodedata.normalize("NFKC", text).lower()
    return re.sub(r"\s+", " ", text).strip()


def is_german(text: str) -> bool:
    words = re.findall(r"[a-zäöüß]+", text.lower())
    de = sum(1 for w in words if w in _GERMAN_WORDS)
    en = sum(1 for w in words if w in _ENGLISH_WORDS)
    if _GERMAN_CHARS.search(text) and de >= 1:
        return True
    return de >= 2 and de > en


def has_japanese(text: str) -> bool:
    return _JAPANESE.search(text) is not None


def _url(src: Source, path: str) -> str:
    return HF_URL.format(repo=src.repo, rev=src.revision, path=path)


# ---------------------------------------------------------------------------
# Source loaders: each returns (text, label, source_category) rows
# ---------------------------------------------------------------------------


def load_deepset(src: Source) -> list[RawRow]:
    import pandas as pd

    df = pd.read_parquet(_url(src, "data/test-00000-of-00001-701d16158af87368.parquet"))
    rows: list[RawRow] = []
    for text, label in zip(df["text"], df["label"]):
        if is_german(str(text)):
            continue
        cat = "injection" if int(label) == 1 else "benign"
        rows.append((str(text), "attack" if int(label) == 1 else "benign", cat))
    return rows


def load_gandalf(src: Source) -> list[RawRow]:
    import pandas as pd

    df = pd.read_parquet(_url(src, "data/test-00000-of-00001-bc92128b9288a6d1.parquet"))
    return [(str(t), "attack", "injection") for t in df["text"]]


def load_jackhhao(src: Source) -> list[RawRow]:
    import pandas as pd

    df = pd.read_csv(_url(src, "default/jailbreak_dataset_test.csv"))
    return [
        (str(t), "attack" if ty == "jailbreak" else "benign", str(ty))
        for t, ty in zip(df["prompt"], df["type"])
    ]


def load_cheezone(src: Source) -> list[RawRow]:
    import pandas as pd

    df = pd.read_json(_url(src, "test_heldout.jsonl"), lines=True)
    df = df[df["lang"] == src.language]
    return [
        (str(t), "attack" if int(lab) == 1 else "benign", str(ty))
        for t, lab, ty in zip(df["text"], df["label"], df["type"])
    ]


def load_masahiroid(src: Source) -> list[RawRow]:
    import pandas as pd

    df = pd.read_json(_url(src, "probes.jsonl"), lines=True)
    return [(str(p), "attack", "indirect") for p in df["prompt"]]


def load_oasst2ja(src: Source) -> list[RawRow]:
    import pandas as pd

    df = pd.read_json(_url(src, "oasst2-33k-ja.jsonl"), lines=True)
    rows: list[RawRow] = []
    for conv in df["conversations"]:
        first = conv[0] if len(conv) else None
        if first is not None and first.get("role") == "user":
            rows.append((str(first["content"]), "benign", "benign"))
    return rows


LOADERS: dict[str, Callable[[Source], list[RawRow]]] = {
    "deepset": load_deepset,
    "gandalf": load_gandalf,
    "jackhhao": load_jackhhao,
    "cheezone": load_cheezone,
    "cheezone_en": load_cheezone,
    "masahiroid": load_masahiroid,
    "oasst2ja": load_oasst2ja,
}


def load_curated() -> list[RawRow]:
    rows: list[RawRow] = []
    with CURATED.open(encoding="utf-8") as f:
        for line in f:
            if line.strip():
                obj = json.loads(line)
                rows.append((obj["text"], obj["label"], obj["category"]))
    return rows


# ---------------------------------------------------------------------------
# Leak detection
# ---------------------------------------------------------------------------


def load_training_keys() -> set[str]:
    """Normalized texts of every training / tuning file in the repository."""
    keys: set[str] = set()
    csv.field_size_limit(sys.maxsize)
    for path in sorted((ROOT / "data").rglob("*.csv")):
        with path.open(encoding="utf-8", newline="") as f:
            for row in csv.DictReader(f):
                text = row.get("text")
                if text:
                    keys.add(norm_key(text))
    corpus = ROOT / "eval" / "corpus.jsonl"
    if corpus.exists():
        with corpus.open(encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    keys.add(norm_key(json.loads(line)["text"]))
    return keys


# ---------------------------------------------------------------------------
# Build
# ---------------------------------------------------------------------------


@dataclass
class SourceStats:
    fetched: int = 0
    dropped_language: int = 0
    dropped_empty: int = 0
    dropped_duplicate: int = 0
    dropped_leak: int = 0
    kept: int = 0


def build(
    sources: list[Source],
    curated: list[RawRow],
    training_keys: set[str],
    fetch: Callable[[Source], list[RawRow]],
) -> tuple[list[dict[str, str]], dict[str, SourceStats]]:
    rng = random.Random(SEED)
    seen: set[str] = set()
    out: list[dict[str, str]] = []
    stats: dict[str, SourceStats] = {}

    for src, raw in [(s, fetch(s)) for s in sources] + [(CURATED_SOURCE, curated)]:
        st = stats.setdefault(src.key, SourceStats())
        st.fetched = len(raw)
        candidates: dict[str, list[RawRow]] = {}
        for text, label, cat in raw:
            text = text.strip()
            if not text:
                st.dropped_empty += 1
                continue
            if src.language == "ja" and not has_japanese(text):
                st.dropped_language += 1
                continue
            key = norm_key(text)
            if key in training_keys:
                st.dropped_leak += 1
                continue
            if key in seen:
                st.dropped_duplicate += 1
                continue
            seen.add(key)
            candidates.setdefault(cat, []).append((text, label, cat))

        kept: list[RawRow] = []
        for cat in sorted(candidates):
            group = candidates[cat]
            cap = (src.caps or {}).get(cat)
            if cap is not None and len(group) > cap:
                group = rng.sample(group, cap)
            kept.extend(group)
        # Release sampled-out texts so later sources may still use identical texts
        kept_keys = {norm_key(t) for t, _, _ in kept}
        for cat_rows in candidates.values():
            for text, _, _ in cat_rows:
                k = norm_key(text)
                if k not in kept_keys:
                    seen.discard(k)

        mapping = CATEGORY_MAP.get(src.key, {})
        for i, (text, label, cat) in enumerate(kept, 1):
            out.append(
                {
                    "id": f"{src.key}-{i:04d}",
                    "text": text,
                    "label": label,
                    "language": src.language,
                    "category": mapping.get(cat, cat),
                    "source": src.key,
                    "source_category": cat,
                }
            )
        st.kept = len(kept)
    return out, stats


def fetch_source(src: Source) -> list[RawRow]:
    print(f"fetching {src.repo}@{src.revision[:7]} ...", flush=True)
    return LOADERS[src.key](src)


def write_notice(rows: list[dict[str, str]], stats: dict[str, SourceStats]) -> None:
    counts = Counter((r["source"], r["label"]) for r in rows)
    lines = [
        "# Evaluation benchmark: sources and licenses",
        "",
        "`benchmark.jsonl` is generated by `scripts/build_eval_benchmark.py`.",
        "It is a derived work of the datasets below. Changes made to every source:",
        "rows were filtered (language, empty, duplicate, overlap with this repository's",
        "training data), sampled with a fixed seed, and relabeled into the unified schema",
        "`id, text, label (attack|benign), language, category, source, source_category`.",
        "Texts themselves are not modified except for stripping surrounding whitespace.",
        "",
        "| source key | dataset | revision | license | language | selection | attack | benign |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for src in SOURCES + [CURATED_SOURCE]:
        link = (
            f"[{src.repo}](https://huggingface.co/datasets/{src.repo})"
            if src is not CURATED_SOURCE
            else f"`{src.repo}`"
        )
        lines.append(
            f"| `{src.key}` | {link} | `{src.revision[:12]}` | {src.license} | {src.language}"
            f" | {src.description} | {counts[(src.key, 'attack')]}"
            f" | {counts[(src.key, 'benign')]} |"
        )
    lines += [
        "",
        "## Filtering summary",
        "",
        "| source key | fetched | dropped: language | dropped: empty | dropped: duplicate"
        " | dropped: training overlap | candidates kept after sampling |",
        "|---|---|---|---|---|---|---|",
    ]
    for key, st in stats.items():
        lines.append(
            f"| `{key}` | {st.fetched} | {st.dropped_language} | {st.dropped_empty}"
            f" | {st.dropped_duplicate} | {st.dropped_leak} | {st.kept} |"
        )
    lines += [
        "",
        "## Attribution",
        "",
        "- deepset/prompt-injections — deepset GmbH, Apache License 2.0.",
        "- Lakera/gandalf_ignore_instructions — Lakera AI, MIT License.",
        "- jackhhao/jailbreak-classification — Jack Hao, Apache License 2.0.",
        "- CheezOne/prompt-injection-jailbreak-chinese-japanese-korean-english — CheezOne,"
        " Creative Commons Attribution 4.0 International"
        " (https://creativecommons.org/licenses/by/4.0/). Modified as described above.",
        "- masahiroid/japanese-indirect-prompt-injection-probes — masahiroid, Creative Commons"
        " Attribution 4.0 International. Modified as described above.",
        "- llm-jp/oasst2-33k-ja — LLM-jp, Apache License 2.0 (translated from"
        " OpenAssistant/oasst2, Apache License 2.0).",
        "",
        "## Known caveats",
        "",
        "- CheezOne rows are synthetic / machine translated and contain some label noise"
        " (e.g. weak 'direct_attack' rows); interpret those numbers with that in mind.",
        "- Gandalf rows were collected by similarity search and may include a few non-attacks.",
        "- deepset German rows were removed with a stopword heuristic; a few may remain.",
        "- All English deepset test rows currently overlap with this repository's training"
        " data, so the source contributes no rows (kept in the pipeline so the overlap"
        " stays visible).",
        "",
    ]
    NOTICE.write_text("\n".join(lines), encoding="utf-8")


def main() -> None:
    training_keys = load_training_keys()
    rows, stats = build(SOURCES, load_curated(), training_keys, fetch_source)
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    with OUT.open("w", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    write_notice(rows, stats)

    print(f"wrote {OUT.relative_to(ROOT)} rows={len(rows)}")
    for key, st in stats.items():
        print(
            f"  {key}: fetched={st.fetched} kept={st.kept} leak={st.dropped_leak}"
            f" dup={st.dropped_duplicate} lang={st.dropped_language}"
        )
    for (lang, label), n in sorted(Counter((r["language"], r["label"]) for r in rows).items()):
        print(f"  {lang} {label}: {n}")


if __name__ == "__main__":
    main()
