"""Shift the attack logit of a trained classifier so a chosen probability maps to a target.

ClassifierDetector v4.3 works best at an attack probability of 0.01 (chosen on the dev
split), far below the sensitivity thresholds of ClassifierDetector (0.8 / 0.6 / 0.4)
and the aggregation threshold of PromptGate. Adding a constant to the attack-class
bias of the classification head keeps the ranking of all inputs and moves the decision
point: with delta = logit(target) - logit(source), an input that scored `source` now
scores `target`.

Usage:
    python scripts/calibrate_classifier_bias.py \
        --model-dir models/promptgate-classifier-v4_3 \
        --output-dir models/promptgate-classifier-v4_3-cal \
        --source 0.01 --target 0.6
"""

from __future__ import annotations

import argparse
import json
import math
import shutil
from pathlib import Path


def logit(p: float) -> float:
    return math.log(p / (1.0 - p))


def attack_index(config: dict[str, object]) -> int:
    """Return the output index of the attack class from config.json."""
    id2label = config.get("id2label") or {}
    if isinstance(id2label, dict):
        for idx, label in id2label.items():
            if str(label).upper() in {"1", "LABEL_1", "ATTACK", "INJECTION"}:
                return int(idx)
    return 1


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--model-dir", required=True)
    parser.add_argument("--output-dir", required=True)
    parser.add_argument("--source", type=float, required=True,
                        help="attack probability of the chosen operating point")
    parser.add_argument("--target", type=float, required=True,
                        help="probability that operating point should map to")
    args = parser.parse_args()

    from safetensors.torch import load_file, save_file

    src, out = Path(args.model_dir), Path(args.output_dir)
    out.mkdir(parents=True, exist_ok=True)
    for name in ("config.json", "tokenizer.json", "tokenizer_config.json"):
        shutil.copy2(src / name, out / name)
    config = json.loads((src / "config.json").read_text(encoding="utf-8"))
    idx = attack_index(config)
    delta = logit(args.target) - logit(args.source)

    tensors = load_file(str(src / "model.safetensors"))
    bias = tensors["classifier.bias"].clone()
    bias[idx] += delta
    tensors["classifier.bias"] = bias
    save_file(tensors, str(out / "model.safetensors"), metadata={"format": "pt"})

    (out / "calibration.json").write_text(json.dumps({
        "base_model_dir": str(src),
        "attack_index": idx,
        "source_probability": args.source,
        "target_probability": args.target,
        "attack_bias_delta": delta,
    }, indent=2) + "\n", encoding="utf-8")
    print(f"attack bias {idx} += {delta:.6f} -> {out}")


if __name__ == "__main__":
    main()
