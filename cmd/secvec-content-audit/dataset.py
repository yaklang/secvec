"""Join private content labels to feature matrices with split guards.

For example, export v1/train.bin with -mode payload -out matrices/v1_train.
Place train.content.jsonl and train.content.meta.json next to train.bin.
Only source-derived primary labels are eligible. Auxiliary labels can
indicate an embedded language and are masked from the corresponding loss.
"""

import hashlib
import json
import re
from pathlib import Path

import numpy as np
from audit import load

SPLITS = ("train", "calibration", "validation")
KEYS = (
    "project",
    "application_group",
    "source_group",
    "sha256",
    "template_group",
    "role_group",
)


def read_exclusions(path, sources):
    rules = {}
    if path is None:
        return rules
    with Path(path).open("rb") as f:
        for line in f:
            r = json.loads(line)
            if r["dataset"] not in sources:
                continue
            key = (r["dataset"], r["id"])
            if key in rules or not r["reason"]:
                raise ValueError("duplicate or unexplained exclusion")
            rules[key] = (r["source"], r["sha256"], r["y"])
    return rules


def join(path, sidecar, classes, split, seen, exclusions=None):
    receipt, a = load(path)
    meta = json.loads(sidecar.with_suffix(".meta.json").read_bytes())
    doc, p, c = a["index"], a["payload"], a["content"]
    if (
        receipt["mode"] != "payload"
        or receipt["input_sha256"] != meta["base_sha256"]
        or len(doc) != meta["rows"]
        or not len(doc)
        or len(np.unique(doc["id"])) != len(doc)
        or c["x"].shape[1] != 96
        or p["x"].shape[1] != 136
        or not np.isfinite(c["x"]).all()
        or not np.isfinite(p["x"]).all()
        or meta["split"] != split
        or not np.array_equal(c["seq"], p["seq"])
        or not np.array_equal(c["field"], p["field"])
        or not np.array_equal(c["size"], p["size"])
    ):
        raise ValueError(f"unaligned matrices {path}")
    counts = np.bincount(p["seq"], minlength=len(doc))
    starts = np.cumsum(counts) - counts
    if (
        not counts.all()
        or not np.array_equal(p["seq"], np.repeat(np.arange(len(doc)), counts))
        or not np.array_equal(p["field"], np.arange(len(p)) - np.repeat(starts, counts))
        or not np.array_equal(np.add.reduceat(p["size"], starts), doc["size"])
    ):
        raise ValueError("inconsistent segment coverage")
    keep = counts == 1
    rows = keep[p["seq"]]
    if not np.array_equal(c["seq"][rows], np.flatnonzero(keep)) or not np.array_equal(
        c["size"][rows], doc["size"][keep]
    ):
        raise ValueError("inconsistent payload segmentation")
    digest = hashlib.sha256()
    y = np.zeros((len(doc), len(classes)), dtype=np.int8)
    project = []
    excluded = 0
    with sidecar.open("rb") as f:
        for i, line in enumerate(f):
            r = json.loads(line)
            digest.update(line)
            if (
                i >= len(doc)
                or r["split"] != split
                or r.get("partition", split) != split
                or r["id"] != doc["id"][i]
                or r["y"] != doc["label"][i]
                or r["bytes"] != doc["size"][i]
            ):
                raise ValueError("annotation mismatch")
            if exclusions and split == "train":
                key = (sidecar.parent.name, r["id"])
                if key in exclusions:
                    if exclusions.pop(key) != (r["project"], r["sha256"], r["y"]):
                        raise ValueError("exclusion does not match annotation")
                    excluded += 1
                    keep[i] = False
            for key in KEYS:
                v = r[key]
                if v and seen[key].setdefault(v, split) != split:
                    raise ValueError(f"{key} crosses partitions")
            project.append(r["project"])
            for j, label in enumerate(classes):
                if label in r["labels"]:
                    y[i, j] = 1
                elif label in r["auxiliary_labels"]:
                    y[i, j] = -1
    if len(project) != len(doc) or digest.hexdigest() != meta["sha256"]:
        raise ValueError("sidecar checksum mismatch")
    # Many segments can describe different languages in one document. Never
    # impute a document label to these fragments for genre training.
    rows = keep[p["seq"]]
    data = (p["x"][rows].copy(), c["x"][rows].copy(), y[keep], np.array(project)[keep])
    return data, {
        "frames": len(doc),
        "used": int(keep.sum()),
        "excluded": excluded,
        "labels": meta["sha256"],
        "input": receipt["input_sha256"],
        "content": receipt["stages"]["content"]["sha256"],
    }


def partitions(training, matrices, sources, classes, exclude=None):
    seen = {k: {} for k in KEYS}
    audit = {}
    datasets = {}
    if len(set(sources)) != len(sources) or not all(
        re.fullmatch(r"[\w.-]+", s) and s not in {".", ".."} for s in sources
    ):
        raise ValueError("expected unique source directory names")
    exclusions = read_exclusions(exclude, sources)
    for split in SPLITS:
        parts = []
        for source in sources:
            side = Path(training) / source / (split + ".content.jsonl")
            if split != "train" and not side.is_file():
                continue
            name = source + "_" + split
            arrays, info = join(
                Path(matrices) / name, side, classes, split, seen, exclusions
            )
            audit[name] = info
            parts.append(arrays)
        datasets[split] = tuple(
            np.concatenate(chunk) for chunk in zip(*parts, strict=True)
        )
        if not datasets[split]:
            raise ValueError("empty partition")
    if exclusions:
        raise ValueError("unmatched author exclusions")
    return datasets, audit
