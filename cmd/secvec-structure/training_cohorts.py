"""Plan grouped offline fits without changing a parent's mass by adding views.

Each JSONL row describes one already audited observation. Keep this private.
The caller binds byte digests and isolation components to the source registry,
including any application, document, template and time fences. This layer
checks the resulting fold, provenance and supervision contract. It does not
sign grants or infer supervision from a detector score.

    python3 training_cohorts.py private.jsonl plan.jsonl --balance template

Use --explore only on a separate candidate manifest and output directory.
Candidate plans are always ineligible for model promotion. Evaluation,
diagnostic and calibration observations have no place in this manifest.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import re
from collections import defaultdict
from pathlib import Path

BALANCE = ("parent", "family", "source", "template")
DIGEST = re.compile(r"[0-9a-f]{64}")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def _identity(row, key):
    value = row.get(key)
    require(isinstance(value, str) and value.strip(), "missing " + key)
    return value


def _digest(row, key):
    value = _identity(row, key)
    require(DIGEST.fullmatch(value), "invalid " + key)
    return value


def _bind(table, key, value, message):
    require(table.setdefault(key, value) == value, message)


def plan(rows, balance="template", *, explore=False, attack_mass=0.2, power=0.5):
    """Return per-observation weights and parent counts.

    Class mass is fixed. Within each class, successively divide mass among
    families, sources and templates, proportional to (distinct parents)^power.
    A power of zero gives each sibling group equal mass. A power of one
    preserves its natural parent frequency. Extra encodings subdivide their
    parent's share. Re-run on the training side of every fold.
    """
    require(
        balance in BALANCE and 0 < attack_mass < 1 and 0 <= power <= 1,
        "invalid weighting",
    )
    level = BALANCE.index(balance)
    rows = list(rows)
    identities, digests, components, templates = set(), set(), {}, {}
    parent_meta, observations, originals = {}, defaultdict(list), set()
    pending = set()
    for i, row in enumerate(rows):
        require(
            type(row) is dict and row.get("partition") == "training",
            "non-training observation",
        )
        sid = _identity(row, "sample_id")
        require(sid not in identities, "duplicate sample ID")
        identities.add(sid)
        sha = _digest(row, "sha256")
        # Two names or transformation recipes can yield identical bytes.
        # Require the caller to resolve the ownership and deduplicate first.
        require(sha not in digests, "duplicate observation digest")
        digests.add(sha)
        parent = _digest(row, "parent")
        group = _identity(row, "group")
        fold = row.get("fold")
        require(type(fold) is int and fold >= 0, "invalid fold")
        label = row.get("label")
        require(label in ("attack", "benign"), "unresolved label")
        source = _identity(row, "source_group")
        template = _identity(row, "template_group")
        family = _identity(row, "family") if label == "attack" else "benign"
        state = row.get("supervision")
        if state == "candidate":
            require(
                explore and row.get("training_eligible") is False,
                "candidate outside exploration",
            )
            pending.add(parent)
        else:
            require(
                state == "reviewed" and row.get("training_eligible") is True,
                "missing training permission",
            )
        _bind(components, group, fold, "isolation group crosses folds")
        _bind(templates, template, (group, fold), "template crosses isolation groups")
        _bind(
            parent_meta,
            parent,
            (label, family, source, template, group, fold, state),
            "inconsistent parent",
        )
        if sha == parent:
            require(parent not in originals, "repeated original")
            originals.add(parent)
        else:
            require(row.get("verified_equal") is True, "unverified transformation")
        observations[parent].append(i)

    require(parent_meta and originals == parent_meta.keys(), "missing parent")
    require(
        {m[0] for m in parent_meta.values()} == {"attack", "benign"},
        "both classes required",
    )
    weights = [0.0] * len(rows)

    def allocate(parents, depth, mass):
        if depth > level:
            for key in parents:
                entries = observations[key]
                split = mass / len(parents) / len(entries)
                for i in entries:
                    weights[i] = split
            return
        bins = defaultdict(list)
        for key in parents:
            bins[parent_meta[key][depth]].append(key)
        total = math.fsum(len(x) ** power for x in bins.values())
        for members in bins.values():
            allocate(members, depth + 1, mass * (len(members) ** power / total))

    for label, fraction in (("attack", attack_mass), ("benign", 1 - attack_mass)):
        allocate(
            [p for p, m in parent_meta.items() if m[0] == label],
            1,
            fraction * len(parent_meta),
        )
    require(math.isclose(math.fsum(weights), len(parent_meta)), "lost parent mass")
    return weights, {
        "schema": "secvec.cohort.v1",
        "experiment_only": bool(explore),
        "observations": len(rows),
        "parents": len(parent_meta),
        "positive_parents": sum(m[0] == "attack" for m in parent_meta.values()),
        "candidate_parents": len(pending),
        "components": len(components),
        "templates": len(templates),
        "sources": len({m[2] for m in parent_meta.values()}),
        "balance": balance,
        "attack_mass": attack_mass,
        "power": power,
    }


def _unique(items):
    parsed = {}
    for k, v in items:
        require(k not in parsed, "duplicate property")
        parsed[k] = v
    return parsed


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("input", type=Path)
    ap.add_argument("output", type=Path)
    ap.add_argument("--explore", action="store_true")
    ap.add_argument("--balance", choices=BALANCE, default="template")
    ap.add_argument("--attack-mass", type=float, default=0.2)
    ap.add_argument("--power", type=float, default=0.5)
    args = ap.parse_args(argv)
    with args.input.open("rb") as stream:
        h = hashlib.sha256()
        rows = []
        for line in stream:
            h.update(line)
            rows.append(json.loads(line, object_pairs_hook=_unique))
    weights, info = plan(
        rows,
        args.balance,
        explore=args.explore,
        attack_mass=args.attack_mass,
        power=args.power,
    )
    info["input_sha256"] = h.hexdigest()
    with args.output.open("x", encoding="utf-8") as out:
        print(json.dumps(info, sort_keys=True), file=out)
        for r, w in zip(rows, weights, strict=True):
            print(
                json.dumps(
                    {"sample_id": r["sample_id"], "weight": w, "fold": r["fold"]}
                ),
                file=out,
            )


if __name__ == "__main__":
    main()
