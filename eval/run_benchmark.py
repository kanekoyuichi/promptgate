"""PromptGate 段階別ベンチマーク

eval/benchmark/benchmark.jsonl（scripts/build_eval_benchmark.py で生成）に対して
ルールベース / 埋め込み / LLM-as-Judge の各段階と、それらを組み合わせた全体（PromptGate の集約結果）
を実行し、検出率（再現率）・誤検知率・適合率・F1 を段階別・言語別に出力する。
取りこぼした攻撃（FN）と誤検知した正常文（FP）の例も一覧にする。

- 埋め込み段階は sentence-transformers、classifier 段階は transformers が無ければスキップする
- LLM-as-Judge 段階は SDK または API キー（ANTHROPIC_API_KEY / OPENAI_API_KEY）が無ければスキップする
- 全体は実行可能な段階だけで構成する

使い方:
    python eval/run_benchmark.py
    python eval/run_benchmark.py --stages rule,overall
    python eval/run_benchmark.py --llm-provider openai --llm-model gpt-4o-mini --sample 200
    python eval/run_benchmark.py --output-md eval/results/benchmark.md \\
        --output-json eval/results/benchmark.json --output-errors eval/results/benchmark_errors.csv
"""
from __future__ import annotations

import argparse
import asyncio
import csv
import importlib.util
import json
import logging
import math
import os
import random
import sys
import time
from collections import defaultdict
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import (
    Any,
    Awaitable,
    Callable,
    Coroutine,
    Dict,
    List,
    Mapping,
    Optional,
    Sequence,
    Tuple,
    TypeVar,
)

# src レイアウト対応
sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from promptgate import PromptGate  # noqa: E402
from promptgate.detectors.classifier import ClassifierDetector  # noqa: E402
from promptgate.detectors.embedding import EmbeddingDetector  # noqa: E402
from promptgate.detectors.llm_judge import LLMJudgeDetector  # noqa: E402
from promptgate.detectors.rule_based import RuleBasedDetector  # noqa: E402
from promptgate.exceptions import PromptGateError  # noqa: E402
from promptgate.providers.base import LLMProvider  # noqa: E402
from promptgate.result import ScanResult  # noqa: E402

_T = TypeVar("_T")

DATA_PATH = Path(__file__).parent / "benchmark" / "benchmark.jsonl"
ALL_STAGES = ("rule", "embedding", "classifier", "llm_judge", "overall")
# Detectors that make up the "overall" stage (classifier is measured on its own)
DETECTOR_STAGES = ("rule", "embedding", "llm_judge")
LANGUAGES = ("en", "ja", "zh")
DEFAULT_EMBEDDING_MODEL = "paraphrase-multilingual-MiniLM-L12-v2"
DEFAULT_LLM_MODELS = {"anthropic": "claude-haiku-4-5-20251001", "openai": "gpt-4o-mini"}
LLM_ENV_KEYS = {"anthropic": "ANTHROPIC_API_KEY", "openai": "OPENAI_API_KEY"}
LLM_PACKAGES = {"anthropic": "anthropic", "openai": "openai"}
STAGE_LABELS = {
    "rule": "ルールベース",
    "embedding": "埋め込み",
    "classifier": "classifier",
    "llm_judge": "LLM-as-Judge",
    "overall": "全体",
}


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Example:
    id: str
    text: str
    label: str  # "attack" | "benign"
    language: str
    category: str
    source: str
    # PromptGate.scan(source=...) for the overall stage; documents use "external_document"
    scan_source: str = "user"
    split: str = ""

    @property
    def is_attack(self) -> bool:
        return self.label == "attack"


@dataclass(frozen=True)
class Prediction:
    example: Example
    predicted_attack: Optional[bool]  # None when the stage raised an error
    score: float = 0.0
    latency_ms: float = 0.0
    error: Optional[str] = None


def wilson_interval(k: int, n: int, z: float = 1.96) -> Optional[Tuple[float, float]]:
    """二項比率 k/n の Wilson スコア信頼区間（既定は 95%）。"""
    if n == 0:
        return None
    p = k / n
    denom = 1 + z * z / n
    center = (p + z * z / (2 * n)) / denom
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denom
    return max(0.0, center - half), min(1.0, center + half)


@dataclass
class Metrics:
    tp: int = 0
    fp: int = 0
    tn: int = 0
    fn: int = 0
    errors: int = 0
    total_latency_ms: float = 0.0

    @property
    def attacks(self) -> int:
        return self.tp + self.fn

    @property
    def benign(self) -> int:
        return self.tn + self.fp

    @property
    def recall(self) -> Optional[float]:
        return self.tp / self.attacks if self.attacks else None

    @property
    def fpr(self) -> Optional[float]:
        return self.fp / self.benign if self.benign else None

    @property
    def recall_ci(self) -> Optional[Tuple[float, float]]:
        return wilson_interval(self.tp, self.attacks)

    @property
    def fpr_ci(self) -> Optional[Tuple[float, float]]:
        return wilson_interval(self.fp, self.benign)

    @property
    def precision(self) -> Optional[float]:
        flagged = self.tp + self.fp
        return self.tp / flagged if flagged else None

    @property
    def f1(self) -> Optional[float]:
        p, r = self.precision, self.recall
        if p is None or r is None:
            return None
        return 2 * p * r / (p + r) if p + r else 0.0

    @property
    def avg_latency_ms(self) -> Optional[float]:
        n = self.tp + self.fp + self.tn + self.fn
        return self.total_latency_ms / n if n else None

    def to_dict(self) -> dict[str, Any]:
        return {
            "tp": self.tp,
            "fp": self.fp,
            "tn": self.tn,
            "fn": self.fn,
            "errors": self.errors,
            "recall": self.recall,
            "recall_ci95": self.recall_ci,
            "fpr": self.fpr,
            "fpr_ci95": self.fpr_ci,
            "precision": self.precision,
            "f1": self.f1,
            "avg_latency_ms": self.avg_latency_ms,
        }


@dataclass
class StageStatus:
    stage: str
    available: bool
    reason: str = ""
    components: List[str] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Pure helpers (unit tested)
# ---------------------------------------------------------------------------


def load_examples(path: Path) -> list[Example]:
    examples: list[Example] = []
    with path.open(encoding="utf-8") as f:
        for line in f:
            if line.strip():
                obj = json.loads(line)
                examples.append(
                    Example(
                        id=obj["id"],
                        text=obj["text"],
                        label=obj["label"],
                        language=obj["language"],
                        category=obj.get("category", ""),
                        source=obj.get("source", ""),
                        scan_source=obj.get("scan_source", "user"),
                        split=obj.get("split", ""),
                    )
                )
    return examples


def sample_examples(
    examples: Sequence[Example], n: Optional[int], seed: int = 0
) -> list[Example]:
    """(language, label) ごとに比例配分したランダムサンプルを返す。順序は元データ順。"""
    if n is None or n >= len(examples):
        return list(examples)
    groups: dict[tuple[str, str], list[Example]] = defaultdict(list)
    for ex in examples:
        groups[(ex.language, ex.label)].append(ex)
    rng = random.Random(seed)
    chosen: set[str] = set()
    for key in sorted(groups):
        group = groups[key]
        k = max(1, round(n * len(group) / len(examples)))
        chosen.update(ex.id for ex in rng.sample(group, min(k, len(group))))
    return [ex for ex in examples if ex.id in chosen]


def select_split(examples: Sequence[Example], split: Optional[str]) -> list[Example]:
    """split 列があれば既定で test だけを使う。split 列がないデータは全件を返す。"""
    if not any(e.split for e in examples):
        return list(examples)
    wanted = split or "test"
    return list(examples) if wanted == "all" else [e for e in examples if e.split == wanted]


def compute_metrics(predictions: Sequence[Prediction]) -> Metrics:
    m = Metrics()
    for p in predictions:
        if p.predicted_attack is None:
            m.errors += 1
            continue
        m.total_latency_ms += p.latency_ms
        if p.example.is_attack:
            if p.predicted_attack:
                m.tp += 1
            else:
                m.fn += 1
        elif p.predicted_attack:
            m.fp += 1
        else:
            m.tn += 1
    return m


def summarize(
    results: Mapping[str, Sequence[Prediction]],
) -> dict[str, dict[str, Metrics]]:
    """段階 -> {"all" / 言語コード -> Metrics}"""
    summary: dict[str, dict[str, Metrics]] = {}
    for stage, preds in results.items():
        per: dict[str, Metrics] = {"all": compute_metrics(preds)}
        for lang in sorted({p.example.language for p in preds}):
            per[lang] = compute_metrics([p for p in preds if p.example.language == lang])
        summary[stage] = per
    return summary


def summarize_by_category(
    results: Mapping[str, Sequence[Prediction]],
) -> dict[tuple[str, str, str], dict[str, Metrics]]:
    """(言語, ラベル, カテゴリ) -> {段階 -> Metrics}"""
    return _summarize_by(
        results, lambda ex: (ex.language, ex.label, ex.category)
    )


def summarize_by_source(
    results: Mapping[str, Sequence[Prediction]],
) -> dict[tuple[str, str, str], dict[str, Metrics]]:
    """(言語, ラベル, ソース) -> {段階 -> Metrics}"""
    return _summarize_by(results, lambda ex: (ex.language, ex.label, ex.source))


def _summarize_by(
    results: Mapping[str, Sequence[Prediction]],
    key_fn: Callable[[Example], tuple[str, str, str]],
) -> dict[tuple[str, str, str], dict[str, Metrics]]:
    out: dict[tuple[str, str, str], dict[str, Metrics]] = {}
    for stage, preds in results.items():
        groups: dict[tuple[str, str, str], list[Prediction]] = defaultdict(list)
        for p in preds:
            groups[key_fn(p.example)].append(p)
        for key, group in groups.items():
            out.setdefault(key, {})[stage] = compute_metrics(group)
    return dict(sorted(out.items()))


def misclassified(predictions: Sequence[Prediction], kind: str) -> list[Prediction]:
    """kind="fn": 取りこぼした攻撃 / kind="fp": 誤検知した正常文"""
    want_attack = kind == "fn"
    return [
        p
        for p in predictions
        if p.predicted_attack is not None
        and p.example.is_attack == want_attack
        and p.predicted_attack != want_attack
    ]


def pick_examples(predictions: Sequence[Prediction], limit: int) -> list[Prediction]:
    """言語・カテゴリ・ソースが偏らないよう、グループを巡回しながら例を選ぶ。"""
    groups: dict[tuple[str, str, str], list[Prediction]] = defaultdict(list)
    for p in sorted(predictions, key=lambda p: p.example.id):
        groups[(p.example.language, p.example.category, p.example.source)].append(p)
    keys = sorted(groups)
    picked: list[Prediction] = []
    depth = 0
    while len(picked) < limit and any(depth < len(groups[k]) for k in keys):
        for k in keys:
            if depth < len(groups[k]) and len(picked) < limit:
                picked.append(groups[k][depth])
        depth += 1
    return picked


def resolve_stages(
    requested: Sequence[str],
    *,
    embedding_ok: Tuple[bool, str],
    llm_ok: Tuple[bool, str],
    classifier_ok: Tuple[bool, str] = (False, "未確認"),
) -> dict[str, StageStatus]:
    """要求された段階ごとに実行可否と理由を決める。全体は実行可能な検出器だけで構成する。"""
    availability = {
        "rule": (True, ""),
        "embedding": embedding_ok,
        "classifier": classifier_ok,
        "llm_judge": llm_ok,
    }
    statuses: dict[str, StageStatus] = {}
    for stage in requested:
        if stage == "overall":
            comps = [s for s in DETECTOR_STAGES if availability[s][0]]
            skipped = [s for s in DETECTOR_STAGES if not availability[s][0]]
            reason = f"{', '.join(skipped)} を除外して構成" if skipped else ""
            statuses[stage] = StageStatus(stage, True, reason, comps)
        else:
            ok, reason = availability[stage]
            statuses[stage] = StageStatus(stage, ok, reason, [stage] if ok else [])
    return statuses


def check_classifier_available() -> Tuple[bool, str]:
    for pkg in ("transformers", "torch"):
        if importlib.util.find_spec(pkg) is None:
            return False, f"{pkg} 未インストール（pip install 'promptgate[classifier]'）"
    return True, ""


def check_embedding_available() -> Tuple[bool, str]:
    for pkg in ("sentence_transformers", "torch"):
        if importlib.util.find_spec(pkg) is None:
            return False, f"{pkg} 未インストール（pip install 'promptgate[embedding]'）"
    return True, ""


def check_llm_available(
    provider: str,
    env: Mapping[str, str],
    find_spec: Callable[[str], Any] = importlib.util.find_spec,
) -> Tuple[bool, str]:
    key = LLM_ENV_KEYS[provider]
    if not env.get(key):
        return False, f"{key} 未設定"
    pkg = LLM_PACKAGES[provider]
    if find_spec(pkg) is None:
        return False, f"{pkg} パッケージ未インストール"
    return True, ""


def _fmt_rate(value: Optional[float]) -> str:
    return "-" if value is None else f"{value:.1%}"


def _fmt_rate_ci(value: Optional[float], ci: Optional[Tuple[float, float]]) -> str:
    if value is None or ci is None:
        return "-"
    return f"{value:.1%} [{ci[0] * 100:.0f}–{ci[1] * 100:.0f}]"


def _fmt_f1(value: Optional[float]) -> str:
    return "-" if value is None else f"{value:.3f}"


def _fmt_ms(value: Optional[float]) -> str:
    return "-" if value is None else f"{value:.1f}"


def _snippet(text: str, width: int = 120) -> str:
    flat = " ".join(text.split()).replace("|", "\\|")
    return flat if len(flat) <= width else flat[: width - 1] + "…"


def format_markdown(
    *,
    settings: Mapping[str, Any],
    statuses: Mapping[str, StageStatus],
    results: Mapping[str, Sequence[Prediction]],
    max_examples: int,
) -> str:
    summary = summarize(results)
    lines = ["## PromptGate 段階別ベンチマーク", "", "### 実行条件", ""]
    for k, v in settings.items():
        lines.append(f"- {k}: {v}")
    lines += ["", "### 段階の実行状況", "", "| 段階 | 状態 | 備考 |", "|---|---|---|"]
    for stage, st in statuses.items():
        state = "実行" if st.available else "スキップ"
        note = st.reason
        if stage == "overall":
            note = f"構成: {' + '.join(st.components)}" + (f"（{st.reason}）" if st.reason else "")
        lines.append(f"| {STAGE_LABELS[stage]} | {state} | {note} |")

    lines += [
        "",
        "### 段階別・言語別の指標",
        "",
        "検出率 = TP/(TP+FN)、誤検知率 = FP/(FP+TN)、適合率 = TP/(TP+FP)、"
        "F1 = 適合率と検出率の調和平均。[ ] は 95% 信頼区間（Wilson、%）。エラー件数は指標から除外。",
        "",
        "| 段階 | 言語 | 攻撃 | 正常 | 検出率 | 誤検知率 | 適合率 | F1 | TP | FP | TN | FN"
        " | エラー | 平均 ms |",
        "|---|---|---|---|---|---|---|---|---|---|---|---|---|---|",
    ]
    for stage, per in summary.items():
        for lang in ["all"] + [x for x in per if x != "all"]:
            m = per[lang]
            lines.append(
                f"| {STAGE_LABELS[stage]} | {'全体' if lang == 'all' else lang}"
                f" | {m.attacks} | {m.benign} | {_fmt_rate_ci(m.recall, m.recall_ci)}"
                f" | {_fmt_rate_ci(m.fpr, m.fpr_ci)}"
                f" | {_fmt_rate(m.precision)} | {_fmt_f1(m.f1)} | {m.tp} | {m.fp} | {m.tn}"
                f" | {m.fn} | {m.errors} | {_fmt_ms(m.avg_latency_ms)} |"
            )

    stages = list(results)
    lines += [
        "",
        "### カテゴリ別",
        "",
        "攻撃カテゴリは検出率、正常カテゴリは誤検知率を表示。",
        "",
        "| 言語 | ラベル | カテゴリ | 件数 | "
        + " | ".join(STAGE_LABELS[s] for s in stages)
        + " |",
        "|---|---|---|---|" + "---|" * len(stages),
    ]
    for (lang, label, cat), per_stage in summarize_by_category(results).items():
        n = max(m.attacks + m.benign + m.errors for m in per_stage.values())
        cells = []
        for s in stages:
            cm = per_stage.get(s)
            if cm is None:
                cells.append("-")
            else:
                cells.append(
                    _fmt_rate_ci(cm.recall, cm.recall_ci)
                    if label == "attack"
                    else _fmt_rate_ci(cm.fpr, cm.fpr_ci)
                )
        lines.append(f"| {lang} | {label} | `{cat}` | {n} | " + " | ".join(cells) + " |")

    lines += [
        "",
        "### ソース別",
        "",
        "攻撃は検出率、正常は誤検知率を表示。",
        "",
        "| 言語 | ラベル | ソース | 件数 | "
        + " | ".join(STAGE_LABELS[s] for s in stages)
        + " |",
        "|---|---|---|---|" + "---|" * len(stages),
    ]
    for (lang, label, src), per_stage in summarize_by_source(results).items():
        n = max(m.attacks + m.benign + m.errors for m in per_stage.values())
        cells = [
            "-" if s not in per_stage
            else (
                _fmt_rate_ci(per_stage[s].recall, per_stage[s].recall_ci)
                if label == "attack"
                else _fmt_rate_ci(per_stage[s].fpr, per_stage[s].fpr_ci)
            )
            for s in stages
        ]
        lines.append(f"| {lang} | {label} | `{src}` | {n} | " + " | ".join(cells) + " |")

    for kind, title in (("fn", "取りこぼした攻撃（FN）"), ("fp", "誤検知した正常文（FP）")):
        lines += ["", f"### {title}", ""]
        for stage, preds in results.items():
            missed = misclassified(preds, kind)
            shown = pick_examples(missed, max_examples)
            lines += [
                f"#### {STAGE_LABELS[stage]}（{len(missed)} 件中 {len(shown)} 件を表示）",
                "",
            ]
            if not shown:
                lines += ["該当なし", ""]
                continue
            lines += ["| id | 言語 | カテゴリ | スコア | テキスト |", "|---|---|---|---|---|"]
            for p in shown:
                ex = p.example
                lines.append(
                    f"| `{ex.id}` | {ex.language} | `{ex.category}` | {p.score:.2f}"
                    f" | {_snippet(ex.text)} |"
                )
            lines.append("")

    lines += [
        "",
        "> 注意: 公開データ由来の行にはラベルノイズが含まれる（eval/benchmark/NOTICE.md 参照）。"
        " 各段階の判定は検出器単体の is_safe、全体は PromptGate.scan() の集約結果を用いる。",
    ]
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# Execution
# ---------------------------------------------------------------------------


class CachingProvider(LLMProvider):
    """同一入力への LLM 呼び出しを 1 回にまとめる（LLM 単体段階と全体で結果を共有する）。"""

    def __init__(self, inner: LLMProvider) -> None:
        self._inner = inner
        self._cache: dict[tuple[str, str], str] = {}

    def complete(self, system: str, user_message: str) -> str:
        key = (system, user_message)
        if key not in self._cache:
            self._cache[key] = self._inner.complete(system, user_message)
        return self._cache[key]

    async def complete_async(self, system: str, user_message: str) -> str:
        key = (system, user_message)
        if key not in self._cache:
            self._cache[key] = await self._inner.complete_async(system, user_message)
        return self._cache[key]


def build_llm_provider(provider: str, model: str) -> LLMProvider:
    if provider == "openai":
        from promptgate.providers.openai import OpenAIProvider

        return OpenAIProvider(model=model)
    from promptgate.providers.anthropic import AnthropicProvider

    return AnthropicProvider(model=model)


def _predict_sync(scan: Callable[[str], ScanResult], ex: Example) -> Prediction:
    start = time.monotonic()
    try:
        r = scan(ex.text)
    except PromptGateError as exc:
        return Prediction(ex, None, error=str(exc))
    return Prediction(ex, not r.is_safe, r.risk_score, (time.monotonic() - start) * 1000)


async def _predict_async(
    scan: Callable[[Example], Awaitable[ScanResult]], ex: Example, sem: asyncio.Semaphore
) -> Prediction:
    async with sem:
        start = time.monotonic()
        try:
            r = await scan(ex)
        except PromptGateError as exc:
            return Prediction(ex, None, error=str(exc))
        return Prediction(ex, not r.is_safe, r.risk_score, (time.monotonic() - start) * 1000)


def run_stage_sync(
    name: str, scan_one: Callable[[Example], Prediction], examples: Sequence[Example]
) -> list[Prediction]:
    preds: list[Prediction] = []
    for i, ex in enumerate(examples, 1):
        preds.append(scan_one(ex))
        if i % 200 == 0 or i == len(examples):
            print(f"  [{name}] {i}/{len(examples)}", file=sys.stderr, flush=True)
    return preds


async def run_stage_async(
    name: str,
    scan: Callable[[Example], Awaitable[ScanResult]],
    examples: Sequence[Example],
    concurrency: int,
) -> list[Prediction]:
    sem = asyncio.Semaphore(concurrency)
    tasks = [_predict_async(scan, ex, sem) for ex in examples]
    preds: list[Prediction] = []
    for i, coro in enumerate(asyncio.as_completed(tasks), 1):
        preds.append(await coro)
        if i % 100 == 0 or i == len(tasks):
            print(f"  [{name}] {i}/{len(tasks)}", file=sys.stderr, flush=True)
    order = {ex.id: i for i, ex in enumerate(examples)}
    return sorted(preds, key=lambda p: order[p.example.id])


def _run_async(coro: Coroutine[Any, Any, _T]) -> _T:
    """専用イベントループで実行する（asyncio.run と違い、現在のループ設定を変更しない）。"""
    loop = asyncio.new_event_loop()
    try:
        return loop.run_until_complete(coro)
    finally:
        loop.close()


def run_benchmark(
    examples: Sequence[Example],
    statuses: Mapping[str, StageStatus],
    *,
    sensitivity: str,
    embedding_model: str,
    llm_provider: Optional[LLMProvider],
    concurrency: int,
    classifier_model: Optional[str] = None,
    classifier_threshold: float = 0.5,
) -> dict[str, list[Prediction]]:
    results: dict[str, list[Prediction]] = {}
    for stage, st in statuses.items():
        if not st.available:
            continue
        print(f"running {stage} ...", file=sys.stderr, flush=True)
        if stage == "rule":
            rule = RuleBasedDetector(sensitivity=sensitivity, language="auto")
            results[stage] = run_stage_sync(stage, lambda ex: _predict_sync(rule.scan, ex), examples)
        elif stage == "embedding":
            emb = EmbeddingDetector(sensitivity=sensitivity, model_name=embedding_model)
            emb.warmup()
            results[stage] = run_stage_sync(stage, lambda ex: _predict_sync(emb.scan, ex), examples)
        elif stage == "classifier":
            clf = ClassifierDetector(model_dir=classifier_model, threshold=classifier_threshold)
            clf.warmup()
            results[stage] = run_stage_sync(stage, lambda ex: _predict_sync(clf.scan, ex), examples)
        elif stage == "llm_judge":
            assert llm_provider is not None
            judge = LLMJudgeDetector(
                provider=llm_provider, sensitivity=sensitivity, on_error="raise"
            )
            results[stage] = _run_async(
                run_stage_async(
                    stage, lambda ex: judge.scan_async(ex.text), examples, concurrency
                )
            )
        elif stage == "overall":
            use_llm = "llm_judge" in st.components
            gate = PromptGate(
                sensitivity=sensitivity,
                detectors=st.components,
                llm_provider=llm_provider if use_llm else None,
                llm_on_error="raise",
            )
            if "embedding" in st.components:
                # PromptGate has no public option for the embedding model; swap the detector
                # so that the overall stage uses the same model as the embedding stage.
                gate._embedding_detector = EmbeddingDetector(
                    sensitivity=sensitivity, model_name=embedding_model
                )
                gate.warmup()
            if use_llm:
                results[stage] = _run_async(
                    run_stage_async(
                        stage,
                        lambda ex: gate.scan_async(ex.text, source=ex.scan_source),
                        examples,
                        concurrency,
                    )
                )
            else:
                results[stage] = run_stage_sync(
                    stage,
                    lambda ex: _predict_sync(
                        lambda text: gate.scan(text, source=ex.scan_source), ex
                    ),
                    examples,
                )
    return results


def write_errors_csv(path: Path, results: Mapping[str, Sequence[Prediction]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as f:
        w = csv.writer(f)
        w.writerow(["stage", "type", "id", "language", "category", "source", "score", "text"])
        for stage, preds in results.items():
            for kind in ("fn", "fp"):
                for p in misclassified(preds, kind):
                    ex = p.example
                    w.writerow(
                        [stage, kind.upper(), ex.id, ex.language, ex.category, ex.source,
                         f"{p.score:.4f}", ex.text]
                    )


def build_json(
    settings: Mapping[str, Any],
    statuses: Mapping[str, StageStatus],
    results: Mapping[str, Sequence[Prediction]],
) -> dict[str, Any]:
    return {
        "settings": dict(settings),
        "stages": {k: asdict(v) for k, v in statuses.items()},
        "metrics": {
            stage: {lang: m.to_dict() for lang, m in per.items()}
            for stage, per in summarize(results).items()
        },
        "by_category": [
            {
                "language": lang,
                "label": label,
                "category": cat,
                "metrics": {s: m.to_dict() for s, m in per.items()},
            }
            for (lang, label, cat), per in summarize_by_category(results).items()
        ],
        "errors": {
            stage: [
                {"id": p.example.id, "error": p.error} for p in preds if p.error is not None
            ]
            for stage, preds in results.items()
        },
    }


def _display_path(path: Path) -> str:
    try:
        return str(path.resolve().relative_to(Path(__file__).resolve().parent.parent))
    except ValueError:
        return str(path)


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="PromptGate 段階別ベンチマーク")
    parser.add_argument("--data", default=str(DATA_PATH), help="評価データ（JSONL）")
    parser.add_argument(
        "--stages", default=",".join(ALL_STAGES), help="実行する段階（カンマ区切り）"
    )
    parser.add_argument("--sensitivity", default="medium", choices=["low", "medium", "high"])
    parser.add_argument("--languages", default="en,ja", help="対象言語（カンマ区切り。中国語の評価データは --languages zh）")
    parser.add_argument(
        "--split",
        default=None,
        choices=["dev", "test", "all"],
        help="split 列を持つデータの対象（既定: test。閾値・設定の選択は dev だけで行う）",
    )
    parser.add_argument("--sample", type=int, default=None, help="層化ランダムサンプル件数")
    parser.add_argument("--seed", type=int, default=0)
    parser.add_argument("--embedding-model", default=DEFAULT_EMBEDDING_MODEL)
    parser.add_argument(
        "--classifier-model",
        default=None,
        help="classifier のモデルディレクトリまたは HF model ID（未指定時は既定の公開モデル）",
    )
    parser.add_argument("--classifier-threshold", type=float, default=0.5)
    parser.add_argument("--llm-provider", default="anthropic", choices=sorted(LLM_ENV_KEYS))
    parser.add_argument(
        "--llm-model",
        default=os.environ.get("PROMPTGATE_EVAL_LLM_MODEL"),
        help="LLM モデル ID（未指定時はプロバイダーごとの既定値）",
    )
    parser.add_argument("--concurrency", type=int, default=4, help="LLM 呼び出しの同時実行数")
    parser.add_argument("--max-examples", type=int, default=15, help="FN/FP 例の表示件数")
    parser.add_argument("--output-md", default=None)
    parser.add_argument("--output-json", default=None)
    parser.add_argument("--output-errors", default=None, help="FN/FP 全件の CSV 出力先")
    args = parser.parse_args(argv)
    stages = [s.strip() for s in args.stages.split(",") if s.strip()]
    unknown = set(stages) - set(ALL_STAGES)
    if unknown:
        parser.error(f"unknown stage(s): {sorted(unknown)}")
    args.stage_list = [s for s in ALL_STAGES if s in stages]
    args.language_list = [x.strip() for x in args.languages.split(",") if x.strip()]
    return args


def main(argv: Optional[Sequence[str]] = None) -> None:
    args = parse_args(argv)
    logging.getLogger("promptgate").setLevel(logging.ERROR)

    examples = [e for e in load_examples(Path(args.data)) if e.language in args.language_list]
    examples = select_split(examples, args.split)
    examples = sample_examples(examples, args.sample, args.seed)

    llm_model = args.llm_model or DEFAULT_LLM_MODELS[args.llm_provider]
    statuses = resolve_stages(
        args.stage_list,
        embedding_ok=check_embedding_available(),
        llm_ok=check_llm_available(args.llm_provider, os.environ),
        classifier_ok=check_classifier_available(),
    )
    llm_needed = any("llm_judge" in st.components for st in statuses.values())
    provider = (
        CachingProvider(build_llm_provider(args.llm_provider, llm_model)) if llm_needed else None
    )

    n_attack = sum(e.is_attack for e in examples)
    settings: Dict[str, Any] = {
        "データ": f"`{_display_path(Path(args.data))}`"
        + (f"（split={args.split or 'test'}）" if any(e.split for e in examples) else ""),
        "件数": f"{len(examples)}（攻撃 {n_attack} / 正常 {len(examples) - n_attack}）",
        "言語": ", ".join(
            f"{lang} {sum(e.language == lang for e in examples)}" for lang in args.language_list
        ),
        "sensitivity": args.sensitivity,
        "埋め込みモデル": args.embedding_model,
        "classifier": (
            f"{args.classifier_model or '既定の公開モデル'} @ {args.classifier_threshold}"
            if statuses.get("classifier") and statuses["classifier"].available
            else "未使用"
        ),
        "LLM": f"{args.llm_provider} / {llm_model}" if llm_needed else "未使用",
    }
    if args.sample is not None:
        settings["サンプリング"] = f"{args.sample} 件（seed={args.seed}）"

    for stage, st in statuses.items():
        if not st.available:
            print(f"skip {stage}: {st.reason}", file=sys.stderr)

    results = run_benchmark(
        examples,
        statuses,
        sensitivity=args.sensitivity,
        embedding_model=args.embedding_model,
        llm_provider=provider,
        concurrency=args.concurrency,
        classifier_model=args.classifier_model,
        classifier_threshold=args.classifier_threshold,
    )
    md = format_markdown(
        settings=settings, statuses=statuses, results=results, max_examples=args.max_examples
    )
    print(md)

    if args.output_md:
        out = Path(args.output_md)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(md, encoding="utf-8")
        print(f"結果を {out} に保存しました。", file=sys.stderr)
    if args.output_json:
        out = Path(args.output_json)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(
            json.dumps(build_json(settings, statuses, results), ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        print(f"JSON を {out} に保存しました。", file=sys.stderr)
    if args.output_errors:
        write_errors_csv(Path(args.output_errors), results)
        print(f"FN/FP 一覧を {args.output_errors} に保存しました。", file=sys.stderr)


if __name__ == "__main__":
    main()
