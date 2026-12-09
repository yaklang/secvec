"""Calibrate a fast gate against the native classifier's positive detections."""

import argparse
import json
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory

import numpy as np
from train import (
    SPLITS,
    describe,
    read_arrays,
    read_fast_arrays,
    write_json,
    write_native,
)


def tree_logits(model, vec):
    result = np.full(len(vec), model["intercept"])
    rows = np.arange(len(vec))
    for tree in model["trees"]:
        slots = np.zeros(len(vec), dtype=int)
        features = np.asarray(tree["features"])
        thresholds = np.asarray(tree["thresholds"])
        for _ in range(3):
            right = vec[rows, features[slots]].astype(np.float64) > thresholds[slots]
            slots = 2 * slots + 1 + right
        result += np.asarray(tree["leaves"])[slots - 7]
    return result


def calibrate(root, models, encoder, scratch, retention):
    if not 0 < retention <= 1:
        raise ValueError("retention must be in (0,1]")
    gate = json.loads((models / "fast-80d.json").read_text())
    native = json.loads((models / "native-128d.json").read_text())
    native_threshold = native["attack_probability_threshold"]
    report = {}
    known = set()
    read_fast_arrays(root, "train", known)
    with TemporaryDirectory(dir=scratch) as tmp:
        for split in SPLITS[1:]:
            x, y, src, family, seen = read_arrays(root, split)
            fast, y, src, family, seen, mask = read_fast_arrays(
                root, split, known, return_mask=True
            )
            x = x[mask]
            path = Path(tmp) / "features.bin"
            write_native(path, x, y, 128)
            raw = subprocess.check_output(
                [
                    str(encoder),
                    "evaluate",
                    "-model",
                    str(models / "waf-request-128.svmodel"),
                    "-input",
                    str(path),
                ]
            )
            native_scores = np.frombuffer(
                raw, dtype=[("p", "<f4"), ("decision", "u1")]
            )["p"].astype(np.float64)
            if len(native_scores) != len(y):
                raise ValueError("unexpected native score count")
            logits = tree_logits(gate, fast)
            if split == "calibration":
                detected = logits[(y == 1) & (native_scores >= native_threshold)]
                if not len(detected):
                    raise ValueError("no calibration true positives")
                k = int(np.floor(len(detected) * (1 - retention)))
                # Include boundary ties. Pick the gate before reading any test scores.
                gate["logit_threshold"] = float(np.partition(detected, k)[k]) - 1e-10
                write_json(
                    models / "cascade.json",
                    {
                        "format": "secvec-waf-cascade-v1",
                        "gate": gate,
                        "confirm": native,
                        "calibration_target_native_tp_retention": retention,
                    },
                )
            escalate = logits >= gate["logit_threshold"]
            joint = np.where(escalate, native_scores, 0.0)
            report[split] = describe(y, joint, src, family, seen, native_threshold)
            report[split].update(
                escalated=int(escalate.sum()),
                escalation_fraction=float(escalate.mean()),
                native_true_positives=int(
                    ((y == 1) & (native_scores >= native_threshold)).sum()
                ),
            )
    write_json(models / "cascade-evaluation.json", report)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset", type=Path, required=True)
    parser.add_argument("--models", type=Path, required=True)
    parser.add_argument("--encoder", type=Path, required=True)
    parser.add_argument("--scratch", type=Path)
    parser.add_argument("--retention", type=float, default=0.99)
    a = parser.parse_args()
    calibrate(a.dataset, a.models, a.encoder.resolve(), a.scratch, a.retention)
