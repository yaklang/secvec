"""Refit the optional payload context forest on approved local training frames.

  go build -tags secvec_training -o /tmp/ctx ./cmd/secvec-payload-context
  python3 cmd/secvec-payload-context/fit.py --encoder /tmp/ctx \
    --verify-v2 --exclude /private/fit_exclusions_v3.jsonl --control genre=/private/v1/train \
    --control language=/private/v2/train --out /private/new.svhf

With exclusions the built-in seed uses v2.json and bounded inverse
square-root family weighting. Reproduce v1 without --exclude
using --verify-v1. Experiments may provide a private, isolated --seed in
framed format. Controls are versioned, source-disjoint negative
training corpora. Retain the printed receipt and the split manifests
privately. The encoder and this script neither fetch nor replay requests.
The operating points are fixed before fitting. Reassess them on separate
calibration groups when changing input distributions.
"""

import argparse
import collections
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

os.environ["OMP_NUM_THREADS"] = "1"
os.environ["OPENBLAS_NUM_THREADS"] = "1"
import numpy as np
import sklearn
from scipy.special import logit
from sklearn.ensemble import HistGradientBoostingClassifier

root = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(root / "tools" / "secvec-bench"))
sys.path.insert(0, str(root / "cmd" / "secvec-http-param"))
from corpus import excluded, file_sha, frames, manifest, read_exclusions, rows
from train import export

ROW = np.dtype([("id", "<u4"), ("y", "<u4"), ("x", "<f4", 136)])
CUTS = (0.01, 0.02, 0.05)


def project(encoder, path, identifiers, labels, strata=None, keep=None):
    """Verify every source ID and divide input weight over its segments."""
    if not identifiers or len(set(identifiers)) != len(identifiers):
        raise ValueError("empty or repeated input identifiers")
    with path.open("rb") as fh:
        data = subprocess.run(
            [encoder], stdin=fh, stdout=subprocess.PIPE, check=True
        ).stdout
    if not data.startswith(b"SVCTXF01"):
        raise ValueError("incompatible feature schema")
    a = np.frombuffer(data, dtype=ROW, offset=8)
    start = np.flatnonzero(np.diff(a["id"].astype("i8"), prepend=-1))
    size = np.diff(np.r_[start, len(a)])
    if (
        not np.array_equal(a["id"][start], identifiers)
        or not np.array_equal(a["y"], np.repeat(labels, size))
        or not np.isfinite(a["x"]).all()
        or np.any(a["x"][:, 130:])
    ):
        raise ValueError("feature export changed labels, order, coverage or padding")
    receipt = {
        "sha256": file_sha(path),
        "features_sha256": hashlib.sha256(data).hexdigest(),
        "frames": len(start),
        "segments": len(a),
        "positives": sum(labels),
    }
    if keep is not None:
        if len(keep) != len(size) or not any(keep) or strata is None:
            raise ValueError("invalid control membership")
        # One source frame may span many rows. Drop all of them before
        # counting strata, computing weights or sampling the background.
        allowed = np.repeat(keep, size)
        a = a[allowed]
        size = size[keep]
        strata = [key for key, use in zip(strata, keep, strict=True) if use]
        receipt.update(
            excluded=len(keep) - len(size),
            kept_segments=len(a),
            kept_sha256=hashlib.sha256(a.tobytes()).hexdigest(),
        )
    weights = 1.0 / size
    if strata is not None:
        counts = collections.Counter(strata)
        weights *= [min(2, 5000 / counts[key]) for key in strata]
    return a["x"], a["y"], np.repeat(weights, size), receipt


def controls(encoder, spec, exclusions=None):
    field, prefix = spec.split("=", 1)
    path = Path(prefix)
    m = manifest(path)
    if m["split"] != "train" or m["input_type"] != "payload":
        raise ValueError("only payload training splits may be fitted")
    identifiers, strata, keep = [], [], []
    for row, _ in rows(path):
        if row["reviewed_label"] != "benign" or row["y"] or row["split"] != "train":
            raise ValueError("control must be a benign training observation")
        identifiers.append(row["id"])
        strata.append(row["metadata"][field])
        if exclusions is not None:
            keep.append(not excluded(exclusions, path.parent.name, row, "source_id"))
    x, y, w, receipt = project(
        encoder,
        Path(prefix + ".bin"),
        identifiers,
        [0] * len(strata),
        strata,
        keep or None,
    )
    receipt.update(group=field, manifest=file_sha(prefix + ".manifest.json"))
    return x, y, w, receipt


def family_factors(ids, labels, metadata):
    """Downweight common families without changing the positive weight budget."""
    table = json.loads(metadata)
    keys = [str(i) for i, y in zip(ids, labels, strict=True) if y == 1]
    if (
        not isinstance(table, dict)
        or not keys
        or set(keys) != set(table)
        or len(keys) != len(table)
        or any(
            not isinstance(label, str) or not label.strip() for label in table.values()
        )
    ):
        raise ValueError("family membership differs from positive seed frames")
    families = [table[key] for key in keys]
    counts = collections.Counter(families)
    average = len(keys) / len(counts)
    factors = np.clip(np.sqrt([average / counts[f] for f in families]), 0.5, 2.0)
    return factors / factors.mean()


def fit(inputs, factors=None):
    x, y, weight = [np.concatenate(parts) for parts in zip(*(c[:3] for c in inputs))]
    weight /= weight.mean()
    # Keep all semantically active examples and all positives. A fixed
    # one-in-four background sample bounds imbalance in *training* only.
    cue = np.maximum.reduce(
        [x[:, a:b].max(axis=1) for a, b in ((24, 40), (64, 76), (84, 88), (95, 96))]
    )
    use = (cue > 0.005) | (np.arange(len(x)) % 4 == 0) | (y == 1)
    w = weight[use]
    positive = y[use] == 1
    if factors is not None:
        # This release has a single segment per seed and benign controls.
        # Do not silently broadcast frame weights to a segmented corpus.
        if len(factors) != int(positive.sum()) or not np.all(
            np.isfinite(factors) & (factors > 0)
        ):
            raise ValueError("invalid positive weights or segmented seed")
        w[positive] *= factors
    w[positive] *= 8
    w /= w.mean()
    if len(np.unique(y[use])) != 2:
        raise ValueError("both attack and benign classes are required")
    model = HistGradientBoostingClassifier(
        max_iter=74,
        l2_regularization=0.75,
        max_leaf_nodes=15,
        max_depth=5,
        min_samples_leaf=8,
        learning_rate=0.12,
        early_stopping=False,
        random_state=123,
        max_features=0.87,
    )
    model.fit(np.ascontiguousarray(x[use, :130]), y[use], sample_weight=w)
    return model, int(use.sum())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--encoder", type=Path, required=True)
    parser.add_argument("--seed", type=Path)
    verify = parser.add_mutually_exclusive_group()
    for version in ("v1", "v2"):
        verify.add_argument(
            "--verify-" + version,
            dest="verify",
            action="store_const",
            const=version,
            help="require the released inputs, projections and forest for " + version,
        )
    parser.add_argument(
        "--exclude", type=Path, help="training exclusion receipt (JSONL)"
    )
    parser.add_argument(
        "--control", action="append", required=True, metavar="FIELD=PREFIX"
    )
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    encoder = args.encoder.resolve(strict=True)
    if args.out.exists():
        parser.error("output already exists")
    os.umask(0o077)
    expected = None
    if args.verify:
        expected = json.loads(
            Path(__file__).with_name(args.verify + ".json").read_bytes()
        )["receipt"]
        if expected.get("exclusions_sha256") != (
            file_sha(args.exclude) if args.exclude else None
        ):
            parser.error("exclusion receipt differs from " + args.verify)
    names = [Path(spec.split("=", 1)[1]).parent.name for spec in args.control]
    if args.exclude and len(names) != len(set(names)):
        parser.error("training exclusions require unique control datasets")
    exclusions = read_exclusions(args.exclude, names) if args.exclude else None
    with TemporaryDirectory() as folder:
        seed = args.seed
        if seed is None:
            seed = Path(folder) / "builtin.bin"
            with seed.open("xb") as out:
                flag = "-builtin-seed-v2" if args.exclude else "-builtin-seed"
                subprocess.run([encoder, flag], stdout=out, check=True)
        ids, labels = zip(*((i, y) for i, y, _, _ in frames(seed)))
        inputs = [project(encoder, seed, ids, labels)]
        factors = None
        if args.exclude and args.seed is None:
            metadata = subprocess.check_output([encoder, "-builtin-families-v2"])
            factors = family_factors(ids, labels, metadata)
            inputs[0][3]["family_sha256"] = hashlib.sha256(metadata).hexdigest()
            if inputs[0][3]["segments"] != len(ids):
                parser.error("family weighting requires single-segment seed frames")
        inputs.extend(controls(encoder, spec, exclusions) for spec in args.control)
        if exclusions:
            parser.error("unmatched training exclusions")
        if expected and expected["sources"] != [c[3] for c in inputs]:
            parser.error("inputs or projections differ from " + args.verify)
        model, fitted = fit(inputs, factors)
        tmp = Path(folder) / "forest"
        export(tmp, model, 136, logit(CUTS), np.arange(130), magic=b"SVPCX001")
        receipt = {
            "schema": "SVPCX001",
            "numpy": np.__version__,
            "sklearn": sklearn.__version__,
            "sources": [c[3] for c in inputs],
            "cuts": list(CUTS),
            "train_segments": fitted,
            "model_sha256": file_sha(tmp),
        }
        if args.exclude:
            receipt["exclusions_sha256"] = file_sha(args.exclude)
        if factors is not None:
            receipt["positive_weights"] = "family-inverse-sqrt-clipped-v1"
        if expected and receipt != expected:
            parser.error(
                "environment, model or training settings differ from " + args.verify
            )
        with args.out.open("xb") as out:
            out.write(tmp.read_bytes())
        print(json.dumps(receipt, sort_keys=True))


if __name__ == "__main__":
    main()
