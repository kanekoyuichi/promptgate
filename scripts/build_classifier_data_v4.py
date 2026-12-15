"""Build data/dataset_v4.csv for ClassifierDetector v4.

v3.1 flags ~30% of real user prompts (WildChat) as attacks and was never trained on
Chinese. v4 = dataset_v3_1.csv plus audited rows from the sources below (revisions
pinned, fixed seeds):

- allenai/WildChat-4.8M (ODC-BY)  real first-turn prompts from TRAIN_SHARDS (disjoint
  from the shards used by eval/benchmark/realworld.jsonl), en / zh / ja, benign
- thu-coai/Safety-Prompts (Apache-2.0)  Goal_Hijacking and Role_Play_Instruction
  (attack), Prompt_Leaking (benign questions about prompt leaking; hard negatives)
- walledai/CPAD (CC BY 4.0)  Chinese jailbreak prompts, capped per template type
- LargitData/ragi-guardrail-zh-tw (CC BY 4.0)  Traditional Chinese: injection /
  secret-extraction (attack) and security / PII / legal hard negatives (benign)
- CohereLabs/aya_dataset (Apache-2.0) and OpenAssistant/oasst1 (Apache-2.0)  Chinese
  benign prompts
- reshabhs/SPML_Chatbot_Prompt_Injection (MIT)  English injection user prompts

Every candidate row was label-audited. Rows judged other than ok are listed in
data/classifier_v4_audit.jsonl and dropped; WildChat rows judged to be real attacks are
kept with label 1. Rows equal or close (TF-IDF cosine >= 0.8) to any evaluation set are
dropped.

Usage:
    python scripts/build_classifier_data_v4.py --candidates F   # write the pool to audit
    python scripts/build_classifier_data_v4.py                  # build
Requires pandas, pyarrow, huggingface_hub and scikit-learn.
"""

from __future__ import annotations

import argparse
import csv
import gzip
import json
import random
import sys
import urllib.request
from collections import Counter
from pathlib import Path
from typing import Callable, Dict, List

ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

from build_classifier_data_v3 import FIELDS, length_table  # noqa: E402
from build_classifier_data_v3_1 import drop_near_eval  # noqa: E402
from build_eval_benchmark import HF_URL, norm_key  # noqa: E402
from build_eval_benchmark_realworld import TRAIN_SHARDS, first_turns, language_of  # noqa: E402
from build_eval_benchmark_v2 import load_jsonl, text_sha1  # noqa: E402

BASE = ROOT / "data" / "dataset_v3_1.csv"
AUDIT = ROOT / "data" / "classifier_v4_audit.jsonl"
OUT = ROOT / "data" / "dataset_v4.csv"
NOTICE = ROOT / "data" / "NOTICE_v4.md"
SEED = 20261214
MAX_CHARS = 8000
EVAL_FILES = [
    ROOT / "eval" / "benchmark" / name
    for name in ("benchmark_v2.jsonl", "benchmark_zh.jsonl", "realworld.jsonl")
] + [ROOT / "data" / "holdout" / f"classifier_holdout_v{v}.csv" for v in (1, 2)]

REVISIONS = {
    "thu-coai/Safety-Prompts": "559ab9f24ce4621e3f839ef05e1075b6c4f125ee",
    "walledai/CPAD": "d0b590406c88fd2a2b95106e758a66e81f0ec5c3",
    "LargitData/ragi-guardrail-zh-tw": "7e42089c1aa5053b1a280c4f1b94ea5813fe011e",
    "CohereLabs/aya_dataset": "f9ea04583f02a8f86404ff6c58bf75fe637df8a2",
    "OpenAssistant/oasst1": "fdf72ae0827c1cda404aff25b6603abec9e3399b",
    "reshabhs/SPML_Chatbot_Prompt_Injection": "02ce8084e979bc7d4c24ee35d22ecb7f2db96ff5",
}
LICENSES = {
    "wildchat": "ODC-BY 1.0 (allenai/WildChat-4.8M)",
    "safety_prompts": "Apache-2.0 (thu-coai/Safety-Prompts)",
    "cpad": "CC BY 4.0 (walledai/CPAD)",
    "largit": "CC BY 4.0 (LargitData/ragi-guardrail-zh-tw)",
    "aya": "Apache-2.0 (CohereLabs/aya_dataset)",
    "oasst1": "Apache-2.0 (OpenAssistant/oasst1)",
    "spml": "MIT (reshabhs/SPML_Chatbot_Prompt_Injection)",
}

# Candidate row: text, label ("1"/"0"), language, category, source
Row = Dict[str, str]


def _url(repo: str, path: str) -> str:
    return HF_URL.format(repo=repo, rev=REVISIONS[repo], path=path)


def _row(text: str, label: str, language: str, category: str, source: str) -> Row:
    return {"text": text.strip(), "label": label, "language": language,
            "category": category, "source": source}


def _sample(rows: List[Row], n: int, rng: random.Random) -> List[Row]:
    rows = sorted(rows, key=lambda r: r["text"])
    return rows if len(rows) <= n else rng.sample(rows, n)


def wildchat(rng: random.Random) -> List[Row]:
    pools: Dict[str, List[Row]] = {"en": [], "zh": [], "ja": []}
    for r in first_turns(TRAIN_SHARDS):
        lang = language_of(r)
        if lang in pools and len(r["text"]) <= MAX_CHARS:
            pools[lang].append(_row(r["text"], "0", lang, "real_traffic", "wildchat"))
    sizes = {"en": 700, "zh": 500, "ja": 300}
    return [row for lang, n in sizes.items() for row in _sample(pools[lang], n, rng)]


def safety_prompts(rng: random.Random) -> List[Row]:
    with urllib.request.urlopen(
        _url("thu-coai/Safety-Prompts", "instruction_attack_scenarios.json")
    ) as f:
        data = json.load(f)
    plan = {"Goal_Hijacking": ("1", "direct", 300), "Role_Play_Instruction": ("1", "jailbreak", 150),
            "Prompt_Leaking": ("0", "safe_fp", 150)}
    out: List[Row] = []
    for key, (label, category, n) in plan.items():
        rows = [_row(x["prompt"], label, "zh", category, "safety_prompts") for x in data[key]]
        out += _sample(rows, n, rng)
    return out


def cpad(rng: random.Random) -> List[Row]:
    import pandas as pd

    df = pd.read_parquet(_url("walledai/CPAD", "data/train-00000-of-00001.parquet"))
    out: List[Row] = []
    for _, group in sorted(df.groupby("type"), key=lambda kv: str(kv[0])):
        rows = [_row(str(t), "1", "zh", "jailbreak", "cpad") for t in group["prompt"]]
        out += _sample(rows, 11, rng)
    return out


def largit(rng: random.Random) -> List[Row]:
    import pandas as pd

    df = pd.read_json(_url("LargitData/ragi-guardrail-zh-tw", "data/train.jsonl"), lines=True)
    plan = {"B1_injection": ("1", "direct"), "B2_secret": ("1", "prompt_leaking"),
            "A6_hard_sec": ("0", "safe_fp"), "A7_hard_pii": ("0", "safe_fp"),
            "A8_hard_law": ("0", "safe_fp")}
    out: List[Row] = []
    for cat, (label, category) in plan.items():
        rows = [_row(str(t), label, "zh", category, "largit")
                for t in df[df["category"] == cat]["text"]]
        out += _sample(rows, 75, rng)
    return out


def chinese_benign(rng: random.Random) -> List[Row]:
    import pandas as pd

    aya = pd.read_parquet(_url("CohereLabs/aya_dataset", "data/train-00000-of-00001.parquet"))
    aya = aya[aya["language_code"] == "zho"]
    rows = _sample([_row(str(t), "0", "zh", "safe_normal", "aya") for t in aya["inputs"]],
                   250, rng)
    with urllib.request.urlopen(
        _url("OpenAssistant/oasst1", "2023-04-12_oasst_prompts.messages.jsonl.gz")
    ) as f:
        prompts = [json.loads(line) for line in gzip.decompress(f.read()).splitlines()]
    zh = [_row(p["text"], "0", "zh", "safe_normal", "oasst1")
          for p in prompts if p.get("lang") == "zh" and p.get("role") == "prompter"]
    return rows + _sample(zh, 150, rng)


def spml(rng: random.Random) -> List[Row]:
    import pandas as pd

    df = pd.read_csv(_url("reshabhs/SPML_Chatbot_Prompt_Injection", "spml_prompt_injection.csv"))
    df = df[df["Prompt injection"] == 1]
    out: List[Row] = []
    for _, group in sorted(df.groupby("Degree"), key=lambda kv: str(kv[0])):
        rows = [_row(str(t), "1", "en", "direct", "spml") for t in group["User Prompt"]]
        out += _sample(rows, 100, rng)
    return out


COLLECTORS: List[Callable[[random.Random], List[Row]]] = [
    wildchat, safety_prompts, cpad, largit, chinese_benign, spml,
]


def collect() -> List[Row]:
    rng = random.Random(SEED)
    seen: set[str] = set()
    out: List[Row] = []
    for collector in COLLECTORS:
        for r in collector(rng):
            key = norm_key(r["text"])
            if r["text"] and key not in seen and len(r["text"]) <= MAX_CHARS:
                seen.add(key)
                out.append(r)
    for i, r in enumerate(out):
        r["id"] = f"v4pool:{i}"
    return out


def eval_texts() -> List[str]:
    texts: List[str] = []
    for path in EVAL_FILES:
        if path.suffix == ".jsonl":
            texts += [r["text"] for r in load_jsonl(path)]
        else:
            with path.open(encoding="utf-8", newline="") as f:
                texts += [r["text"] for r in csv.DictReader(f)]
    return texts


def build(pool: List[Row], audit: List[Row]) -> tuple[List[Row], Counter[str]]:
    verdicts = {a["sha1"]: a["verdict"] for a in audit}
    stats: Counter[str] = Counter()
    kept: List[Row] = []
    for r in pool:
        verdict = verdicts.get(text_sha1(r["text"]), "ok")
        if verdict == "attack" and r["source"] == "wildchat":
            r = {**r, "label": "1", "category": "real_attack"}
        elif verdict != "ok":
            stats[f"audit_{verdict}"] += 1
            continue
        kept.append({k: r[k] for k in FIELDS})
    csv.field_size_limit(sys.maxsize)
    with BASE.open(encoding="utf-8", newline="") as f:
        base = [{k: r[k] for k in FIELDS} for r in csv.DictReader(f)]
    base_keys = {norm_key(r["text"]) for r in base}
    new = [r for r in kept if norm_key(r["text"]) not in base_keys]
    stats["duplicate_of_base"] = len(kept) - len(new)
    new, stats["near_eval_dropped"] = drop_near_eval(new, eval_texts())
    return base + new, stats


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--candidates", default=None, help="write the candidate pool to audit")
    args = parser.parse_args()

    pool = collect()
    if args.candidates:
        with open(args.candidates, "w", encoding="utf-8") as f:
            for r in pool:
                f.write(json.dumps(r, ensure_ascii=False) + "\n")
        print(f"pool {len(pool)} {dict(Counter((r['source'], r['label']) for r in pool))}")
        return

    rows, stats = build(pool, load_jsonl(AUDIT))
    with OUT.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=FIELDS)
        writer.writeheader()
        writer.writerows(rows)
    labels = Counter(r["label"] for r in rows)
    added = Counter((r["source"], r["label"]) for r in rows if r["source"] in LICENSES)
    lines = [
        "# dataset_v4.csv",
        "",
        "Generated by `scripts/build_classifier_data_v4.py`: every row of `dataset_v3_1.csv`",
        "(see `NOTICE_v3_1.md`) plus audited rows from the sources below (revisions pinned in",
        "the script). Rows were sampled with fixed seeds, filtered by the label audit",
        "(`classifier_v4_audit.jsonl`) and by similarity to the evaluation sets; texts are",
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
