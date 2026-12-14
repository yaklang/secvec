"""Adapt the repository's wild payload fixture to B01 without changing its labels.

The legacy filename contains "holdout", but this is a development benchmark.
Use an output directory outside the checkout. Retain duplicate rows and the
original record ordinal to compare every decision against earlier revisions.
"""

import argparse
import hashlib
import os
from pathlib import Path

from corpus import FRAME, annotation, dump, file_sha, sha
from score import publish, read_jsonl


def convert(source, output, split="wild_holdout"):
    output.mkdir(mode=0o700)
    data = output / "requests.bin"
    labels = output / "labels.jsonl"
    digest = hashlib.sha256()
    count = 0
    with publish(data) as frames, publish(labels) as side:
        for idx, row in enumerate(read_jsonl(source)):
            if row["split"] != split:
                continue
            raw = row["payload"].encode()
            family = row["label"]
            if not family.startswith(("Atk", "Benign")) or not raw:
                raise ValueError(f"unknown label or empty input at {idx}")
            y = int(family.startswith("Atk"))
            label = "attack" if y else "benign"
            fields = []
            if type(row.get("is_needle", False)) is not bool:
                raise ValueError(f"invalid evidence flag at {idx}")
            if row.get("is_needle", False):
                lo, hi = row["needle_start"], row["needle_end"]
                if not y or type(lo) is not int or type(hi) is not int or not 0 <= lo < hi <= len(raw):
                    raise ValueError(f"invalid reference span at {idx}")
                item, _ = annotation("payload", "text", "", lo, raw[lo:hi], evidence=True, label=label)
                fields.append(item)
            header = FRAME.pack(idx, y, len(raw))
            for buf in (header, raw):
                digest.update(buf)
                frames.write(buf)
            record = {
                "id": idx,
                "y": y,
                "sha256": sha(raw),
                "input_type": "payload",
                "source_group": row["source"],
                "split": "development",
                "original_label": family,
                "reviewed_label": label,
                "label_confidence": "unreviewed",
                "expected_coverage": "complete",
                "field_annotations": fields,
                "metadata": {"family": family, "original_id": row["id"], "original_split": split},
            }
            side.write(dump(record) + b"\n")
            count += 1
        if not count:
            raise ValueError("empty split")
    note = {
        "schema": "secvec.wild.v1",
        "rows": count,
        "split": "development",
        "original_split": split,
        "source_sha256": file_sha(source),
        "base_sha256": digest.hexdigest(),
        "sha256": file_sha(labels),
    }
    with publish(output / "labels.jsonl.manifest.json") as f:
        f.write(dump(note) + b"\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--split", choices=("wild_holdout", "wild_train"), default="wild_holdout")
    options = parser.parse_args()
    os.umask(0o077)
    convert(options.source, options.output, options.split)
