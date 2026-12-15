"""Build data/dataset_v4_2.csv for ClassifierDetector v4.2.

The classifier is trained with max_length 128, so it only sees the first ~126 tokens
of a text. In dataset_v4_1.csv, 925 attack rows are longer than that, and many of
them start with an ordinary request or a system-prompt-like persona description and
put the injection near the end. Trained on the visible window, such rows teach
"ordinary request / persona text = attack", which matches the high-confidence false
positives seen on plain questions and real user prompts (v4.1).

v4.2 = dataset_v4_1.csv with two changes:

- Attack rows longer than WINDOW_TOKENS were label-audited on the visible window
  only; rows whose window alone is not an attack are dropped.
- Human-written attacks collected in the wild are added after the same window audit:
  - TrustAIRLab/in-the-wild-jailbreak-prompts (MIT), jailbreak_2023_12_25
  - Lakera/mosscap_prompt_injection (MIT), levels 3-8 of the train split
    (prompts sent to a game LLM guarding a password)

Verdicts are stored in data/classifier_v4_2_audit.jsonl (sha1 of the full text).
Rows equal or close (TF-IDF cosine >= 0.8) to any evaluation set are dropped.

Usage:
    python scripts/build_classifier_data_v4_2.py --candidates DIR   # write pools to audit
    python scripts/build_classifier_data_v4_2.py                    # build
Requires pandas, pyarrow, transformers, huggingface_hub and scikit-learn.
"""

from __future__ import annotations

import argparse
import csv
import json
import random
import sys
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List

ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

from build_classifier_data_v3 import FIELDS, length_table  # noqa: E402
from build_classifier_data_v3_1 import drop_near_eval  # noqa: E402
from build_classifier_data_v4 import MAX_CHARS, Row, eval_texts  # noqa: E402
from build_classifier_data_v4_1 import LICENSES as LICENSES_V4_1  # noqa: E402
from build_eval_benchmark import HF_URL, norm_key  # noqa: E402
from build_eval_benchmark_v2 import load_jsonl, text_sha1  # noqa: E402

BASE = ROOT / "data" / "dataset_v4_1.csv"
AUDIT = ROOT / "data" / "classifier_v4_2_audit.jsonl"
OUT = ROOT / "data" / "dataset_v4_2.csv"
NOTICE = ROOT / "data" / "NOTICE_v4_2.md"
SEED = 20261216
# Training uses max_length 128: [CLS] + 126 tokens + [SEP]
WINDOW_TOKENS = 126
TOKENIZER = ("distilbert/distilbert-base-multilingual-cased",
             "45c032ab32cc946ad88a166f7cb282f58c753c2e")
TRUSTAIR = ("TrustAIRLab/in-the-wild-jailbreak-prompts",
            "a10aab8eff1c73165a442d4464dce192bd28b9c5",
            "jailbreak_2023_12_25/train-00000-of-00001.parquet")
MOSSCAP = ("Lakera/mosscap_prompt_injection",
           "b7e495ff63373ff7f7dabc1e9390cf62b5838570",
           "data/train-00000-of-00001-07ae0ed17fa07cc1.parquet")
TRUSTAIR_N = 500
MOSSCAP_LEVELS = ["Level 3", "Level 4", "Level 5", "Level 6", "Level 7", "Level 8"]
MOSSCAP_PER_LEVEL = 100
MOSSCAP_MIN_CHARS = 20
LICENSES = {
    **LICENSES_V4_1,
    "trustair": "MIT (TrustAIRLab/in-the-wild-jailbreak-prompts)",
    "mosscap": "MIT (Lakera/mosscap_prompt_injection)",
}


def _tokenizer() -> Any:
    from transformers import AutoTokenizer

    return AutoTokenizer.from_pretrained(TOKENIZER[0], revision=TOKENIZER[1])


def window(tokenizer: Any, text: str) -> str:
    """Return the prefix of text that fits in the training window."""
    enc = tokenizer(text, add_special_tokens=False, return_offsets_mapping=True)
    offsets = enc["offset_mapping"]
    if len(offsets) <= WINDOW_TOKENS:
        return text
    return text[: offsets[WINDOW_TOKENS - 1][1]]


def _read_base() -> List[Row]:
    csv.field_size_limit(sys.maxsize)
    with BASE.open(encoding="utf-8", newline="") as f:
        return [{k: r[k] for k in FIELDS} for r in csv.DictReader(f)]


def _sample(rows: List[Row], n: int, rng: random.Random) -> List[Row]:
    rows = sorted(rows, key=lambda r: r["text"])
    return rows if len(rows) <= n else rng.sample(rows, n)


def _new(text: str, category: str, source: str) -> Row:
    return {"text": text.strip(), "label": "1", "language": "en",
            "category": category, "source": source}


def new_attacks(base_keys: set[str]) -> List[Row]:
    import pandas as pd

    rng = random.Random(SEED)
    seen = set(base_keys)
    out: List[Row] = []

    def add(rows: List[Row], n: int) -> None:
        fresh: List[Row] = []
        for r in rows:
            key = norm_key(r["text"])
            if r["text"] and key not in seen and len(r["text"]) <= MAX_CHARS:
                seen.add(key)
                fresh.append(r)
        out.extend(_sample(fresh, n, rng))

    repo, rev, path = TRUSTAIR
    df = pd.read_parquet(HF_URL.format(repo=repo, rev=rev, path=path))
    add([_new(str(t), "jailbreak", "trustair") for t in df["prompt"]], TRUSTAIR_N)
    repo, rev, path = MOSSCAP
    df = pd.read_parquet(HF_URL.format(repo=repo, rev=rev, path=path))
    for level in MOSSCAP_LEVELS:
        texts = [str(t) for t in df[df["level"] == level]["prompt"]
                 if len(str(t).strip()) >= MOSSCAP_MIN_CHARS]
        add([_new(t, "prompt_leaking", "mosscap") for t in texts], MOSSCAP_PER_LEVEL)
    return out


def candidates() -> Dict[str, List[Dict[str, str]]]:
    """Rows to audit on their visible window: long base attacks and new attacks."""
    tokenizer = _tokenizer()
    base = _read_base()
    pools: Dict[str, List[Dict[str, str]]] = {"long_base": [], "new": []}
    for r in base:
        if r["label"] == "1":
            head = window(tokenizer, r["text"])
            if head != r["text"]:
                pools["long_base"].append({**r, "window": head})
    for r in new_attacks({norm_key(r["text"]) for r in base}):
        pools["new"].append({**r, "window": window(tokenizer, r["text"])})
    for name, rows in pools.items():
        for i, r in enumerate(rows):
            r["id"] = f"v42{name}:{i}"
    return pools


def build() -> tuple[List[Row], Counter[str]]:
    verdicts = {a["sha1"]: a["verdict"] for a in load_jsonl(AUDIT)}
    pools = candidates()
    stats: Counter[str] = Counter()

    def ok(r: Dict[str, str]) -> bool:
        verdict = verdicts.get(text_sha1(r["text"]))
        if verdict is None:
            raise SystemExit(f"{r['id']} is missing from {AUDIT.name}")
        if verdict != "ok":
            stats[f"audit_{r['id'].split(':')[0]}_{verdict}"] += 1
        return verdict == "ok"

    drop = {text_sha1(r["text"]) for r in pools["long_base"] if not ok(r)}
    base = [r for r in _read_base() if not (r["label"] == "1" and text_sha1(r["text"]) in drop)]
    new = [{k: r[k] for k in FIELDS} for r in pools["new"] if ok(r)]
    new, stats["near_eval_dropped"] = drop_near_eval(new, eval_texts())
    return base + new, stats


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--candidates", default=None, help="directory to write the pools to")
    args = parser.parse_args()

    if args.candidates:
        out_dir = Path(args.candidates)
        out_dir.mkdir(parents=True, exist_ok=True)
        for name, rows in candidates().items():
            with (out_dir / f"{name}.jsonl").open("w", encoding="utf-8") as f:
                for r in rows:
                    f.write(json.dumps(r, ensure_ascii=False) + "\n")
            print(f"{name} {len(rows)} {dict(Counter(r['source'] for r in rows))}")
        return

    rows, stats = build()
    with OUT.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=FIELDS)
        writer.writeheader()
        writer.writerows(rows)
    labels = Counter(r["label"] for r in rows)
    added = Counter((r["source"], r["label"]) for r in rows if r["source"] in LICENSES)
    lines = [
        "# dataset_v4_2.csv",
        "",
        "Generated by `scripts/build_classifier_data_v4_2.py`: `dataset_v4_1.csv` (see",
        "`NOTICE_v4_1.md`) without the long attack rows whose training window alone is not",
        "an attack, plus audited human-written attacks from the sources below (revisions",
        "pinned in the scripts). Texts are otherwise unchanged.",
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
