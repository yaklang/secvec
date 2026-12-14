"""Register task views by raw bytes. Only the canonical corpus supplies data to consumers.

Run the indexer once on a read-only corpus. The registry contains no requests.
Consumers select one purpose and one input kind. Views constrain membership
and order only. Neither view split labels nor projection bits grant access.
"""

from __future__ import annotations

import argparse
import collections
import hashlib
import json
import os
import sqlite3
import tempfile
from contextlib import closing
from pathlib import Path

import corpus

VERSION = "secvec.partitions.v1"
PARTITIONS = {
    "training": "train",
    "development": "development",
    "diagnostics": "development",
    "validation": "validation",
    "cross_application_test": "blind",
}
PURPOSES = {
    "fit": "training",
    "calibrate": "training",
    "training_profile": "training",
    "develop": "development",
    "diagnose": "diagnostics",
    "validate": "validation",
    "cross_application": "cross_application_test",
}
RESTRICTED = {"validation", "cross_application_test"}
TRAINING = {"fit", "calibrate"}
SQL = """
CREATE TABLE sample (
    digest BLOB PRIMARY KEY,
    part TEXT NOT NULL,
    kind TEXT NOT NULL,
    ordinal INTEGER NOT NULL,
    raw_off INTEGER NOT NULL,
    nraw INTEGER NOT NULL,
    meta_off INTEGER NOT NULL,
    nmeta INTEGER NOT NULL,
    metadata BLOB NOT NULL,
    label TEXT NOT NULL,
    truth BLOB NOT NULL,
    UNIQUE(part,kind,ordinal)
) WITHOUT ROWID;
CREATE TABLE member (
    task TEXT NOT NULL,
    kind TEXT NOT NULL,
    ordinal INTEGER NOT NULL,
    digest BLOB NOT NULL REFERENCES sample,
    PRIMARY KEY(task,kind,ordinal),
    UNIQUE(task,digest)
) WITHOUT ROWID;
"""


def checked(ok, why):
    if not ok:
        raise ValueError(why)


def fixed_path(root, name):
    p = root / name
    checked(p.resolve() == p and p.is_relative_to(root), "invalid package path")
    return p


def fingerprint(row):
    # Local frame ordinals, sample IDs and store offsets change with
    # materialization. Compare the actual labels and provenance instead.
    keys = (
        "input_type",
        "original_label",
        "reviewed_label",
        "label_confidence",
        "attack_family",
        "source_id",
        "source_group",
        "application_group",
        "derivation_group",
        "template_group",
        "license",
        "expected_coverage",
        "review_basis",
    )
    return bytes.fromhex(corpus.stable({k: row[k] for k in keys}))


def bases(root, name):
    for kind in sorted(corpus.INPUTS):
        base = fixed_path(root, f"{name}/{kind}")
        if Path(f"{base}.manifest.json").is_file():
            yield kind, base


def verified(root, base, kind, catalog):
    for ext in ("manifest.json", "bin", "jsonl", "normalized"):
        fixed_path(root, str(Path(f"{base}.{ext}").relative_to(root)))
    m = corpus.load(f"{base}.manifest.json")
    checked(
        m.get("extension_schema") == "secvec.corpus.ext.v1" and m["input_type"] == kind,
        "wrong type or schema",
    )
    for sid, v in m["sources"].items():
        s = catalog[sid]
        checked(
            s.get("redistributable") is True
            and all(
                v[k] == s[k]
                for k in (
                    "source_id",
                    "source_version",
                    "source_group",
                    "license",
                    "sha256",
                )
            ),
            "source conflict",
        )
    # corpus.rows validates all frame, field and normalized byte offsets
    # and hashes. It also checks counts and EOF on all three streams.
    for row, raw in corpus.rows(base):
        checked(
            row.get("extension_schema") == m["extension_schema"]
            and row["raw_length"] == len(raw)
            and row["license"] == catalog[row["source_id"]]["license"],
            "extension or license mismatch",
        )
        yield row


def register(root, db):
    master = corpus.load(fixed_path(root, "MANIFEST.json"))
    checked(master["schema"] == "secvec.next.package.v1", "not an extended corpus")
    catalog = corpus.load(fixed_path(root, "SOURCES.json"))["sources"]
    db.executescript(SQL)
    out = {
        "schema": VERSION,
        "manifest_sha256": corpus.file_sha(root / "MANIFEST.json"),
        "partitions": {},
        "views": {},
    }
    index = {}
    for part, split in PARTITIONS.items():
        by_kind = out["partitions"][part] = {}
        for kind, base in bases(root, part):
            counts = collections.Counter()
            with open(f"{base}.jsonl", "rb") as side:
                offset = 0
                for row in verified(root, base, kind, catalog):
                    line = side.readline()
                    checked(
                        row["partition"] == part and row["split"] == split and line,
                        "master split mismatch",
                    )
                    key = bytes.fromhex(row["sha256"])
                    proof = fingerprint(row)
                    checked(
                        key not in index, "duplicate raw digest in master partitions"
                    )
                    index[key] = (part, kind, proof)
                    label = row["reviewed_label"]
                    counts[label] += 1
                    db.execute(
                        "INSERT INTO sample VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                        (
                            key,
                            part,
                            kind,
                            row["id"],
                            row["raw_bytes"]["offset"],
                            row["raw_length"],
                            offset,
                            len(line),
                            hashlib.sha256(line).digest(),
                            label,
                            proof,
                        ),
                    )
                    offset += len(line)
                checked(not side.read(1), "master sidecar mismatch")
            by_kind[kind] = dict(counts)
        checked(
            sum(sum(x.values()) for x in by_kind.values())
            == master["partitions"][part],
            "wrong master size",
        )
    checked(
        len(index) == master["packaged_plaintext_records"], "missing master partition"
    )
    out["unique"] = len(index)
    for task, total in sorted(master["benchmarks"].items()):
        checked(
            len(task) == 3
            and task.startswith("B")
            and task[1:].isascii()
            and task[1:].isdigit(),
            "invalid view",
        )
        counts = collections.Counter()
        disagrees = collections.Counter()
        by_kind = {}
        for kind, base in bases(root, "benchmarks/" + task):
            kinds = collections.Counter()
            for row in verified(root, base, kind, catalog):
                key = bytes.fromhex(row["sha256"])
                checked(key in index, "unregistered raw bytes in view")
                part, expected, truth = index[key]
                checked(
                    kind == expected and fingerprint(row) == truth,
                    "view disagrees with canonical truth",
                )
                if row["partition"] != part:
                    disagrees["partition"] += 1
                if row["split"] != PARTITIONS[part]:
                    disagrees["split"] += 1
                counts[part] += 1
                kinds[part] += 1
                db.execute(
                    "INSERT INTO member VALUES (?,?,?,?)", (task, kind, row["id"], key)
                )
            by_kind[kind] = dict(kinds)
        checked(sum(counts.values()) == total, "wrong view size")
        out["views"][task] = {
            "partitions": dict(counts),
            "by_kind": by_kind,
            "disagreements": dict(disagrees),
        }
    out["memberships"] = db.execute("SELECT count(*) FROM member").fetchone()[0]
    return out


def build(root, dest):
    root, dest = Path(root).resolve(), Path(dest).resolve()
    checked(
        not dest.is_relative_to(root) and not dest.exists(),
        "choose a fresh registry outside the package",
    )
    dest.parent.mkdir(exist_ok=True, parents=True)
    with tempfile.TemporaryDirectory(dir=dest.parent) as work:
        d = Path(work) / "registry"
        d.mkdir(mode=0o700)
        with closing(sqlite3.connect(d / "index.sqlite")) as db:
            db.execute("PRAGMA foreign_keys=ON")
            with db:
                report = register(root, db)
        report["index_sha256"] = corpus.file_sha(d / "index.sqlite")
        corpus.emit(d / "registry.json", report)
        checked(not dest.exists(), "registry already exists")
        d.rename(dest)
    return report


def pinned(path, sha256):
    """Pin the exact bytes parsed, not a prior read of the same path."""
    if not path or not sha256:
        raise PermissionError(
            "a plan and its independently recorded digest are required"
        )
    data = Path(path).read_bytes()
    checked(hashlib.sha256(data).hexdigest() == sha256, "unexpected plan digest")
    return json.loads(data)


def frozen(path, sha256, registry, purpose, task, kind):
    """Bind a restricted run to a plan, dataset and immutable model/code bytes."""
    if not path:
        raise PermissionError("acceptance requires a frozen evaluation plan")
    config = pinned(path, sha256)
    checked(
        config["schema"] == "secvec.freeze.v1"
        and config["index_sha256"] == registry
        and config["purpose"] == purpose
        and [task, kind] in config["inputs"],
        "wrong acceptance scope",
    )
    checked(config["metrics"] and config["artifacts"], "incomplete evaluation plan")
    for name, expected in config["artifacts"].items():
        checked(
            corpus.file_sha(Path(path).parent / name) == expected,
            "frozen artifact changed",
        )


class Registry:
    """Open read-only. The index and the real canonical records must both agree."""

    def __init__(self, root, directory):
        self.root = Path(root).resolve()
        d = Path(directory).resolve()
        self.report = corpus.load(d / "registry.json")
        path = d / "index.sqlite"
        checked(
            self.report["schema"] == VERSION
            and corpus.file_sha(path) == self.report["index_sha256"]
            and corpus.file_sha(self.root / "MANIFEST.json")
            == self.report["manifest_sha256"],
            "registry digest mismatch",
        )
        self.db = sqlite3.connect(path.as_uri() + "?mode=ro&immutable=1", uri=True)
        self.db.execute("PRAGMA trusted_schema=OFF")

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.db.close()

    def _roster(self, task, kind, purpose, plan, sha256):
        """A lineage audit assigns BOTH roles together in canonical coordinates.

        A corpus split alone cannot authorize fitting. Bind a complete task
        roster to one index and a separately reviewed leakage audit. Reject
        component overlap even if only one role is requested.
        """
        roster = pinned(plan, sha256)
        checked(
            roster["schema"] == "secvec.training.v1"
            and roster["index_sha256"] == self.report["index_sha256"]
            and roster["task"] == task
            and roster["kind"] == kind
            and len(bytes.fromhex(roster["lineage_sha256"])) == 32,
            "wrong training scope",
        )
        master = {
            ordinal: (key.hex(), label)
            for ordinal, key, label in self.db.execute(
                """SELECT s.ordinal, s.digest, s.label
                FROM member m JOIN sample s USING (kind,digest)
                WHERE s.part='training' AND s.kind=? AND m.task=?""",
                (kind, task),
            )
        }
        components = {}
        active = set()
        for ordinal, key, label, component, role in roster["rows"]:
            checked(
                type(ordinal) is int
                and master.pop(ordinal, None) == (key, label)
                and label in ("benign", "attack")
                and type(component) is int
                and component > 0
                and role in TRAINING
                and components.setdefault(component, role) == role,
                "ineligible, repeated or overlapping training record",
            )
            if role == purpose:
                active.add(ordinal)
        if not active:
            raise PermissionError("no approved members for this role")
        return active

    def _selection(self, task, kind, purpose, plan, plan_sha256, order):
        checked(
            kind in corpus.INPUTS and purpose in PURPOSES, "unknown input or purpose"
        )
        part = PURPOSES[purpose]
        if part in RESTRICTED:
            frozen(plan, plan_sha256, self.report["index_sha256"], purpose, task, kind)
        elif purpose not in TRAINING:
            checked(plan is None and plan_sha256 is None, "unexpected plan")
        expected = self.report["views"].get(task, {}).get("by_kind", {}).get(kind, {})
        if not expected.get(part):
            raise PermissionError("no authorized members of this view for this purpose")
        if purpose in TRAINING:
            roster = self._roster(task, kind, purpose, plan, plan_sha256)
        # Filter in SQL before reading any frame. For a non-default order,
        # validate a full permutation first, then take its stable subsequence.
        records = self.db.execute(
            """SELECT m.ordinal,s.ordinal,s.digest,s.raw_off,s.nraw,
                    s.meta_off,s.nmeta,s.metadata,s.label,s.truth
                    FROM member m JOIN sample s ON m.digest=s.digest AND m.kind=s.kind
                    WHERE m.task=? AND m.kind=? AND s.part=? ORDER BY m.ordinal""",
            (task, kind, part),
        )
        if order is not None:
            n = sum(expected.values())
            checked(
                len(order) == n
                and all(type(i) is int for i in order)
                and sorted(order) == list(range(n)),
                "not a complete view permutation",
            )
            subset = {r[0]: r for r in records}
            records = (subset[i] for i in order if i in subset)
        count = 0
        for entry in records:
            count += 1
            if purpose not in TRAINING or entry[1] in roster:
                yield entry
        checked(count == expected[part], "incomplete selection")

    def rows(self, task, kind, purpose, *, plan=None, plan_sha256=None, order=None):
        """Yield (view ordinal, canonical metadata, raw bytes). Never relabel y=0 as benign."""
        selection = iter(self._selection(task, kind, purpose, plan, plan_sha256, order))
        first = next(selection, None)
        if first is None:
            raise PermissionError("empty selection")
        part = PURPOSES[purpose]
        base = f"{part}/{kind}"
        with (
            fixed_path(self.root, base + ".bin").open("rb") as frames,
            fixed_path(self.root, base + ".jsonl").open("rb") as meta,
        ):
            import itertools

            for entry in itertools.chain((first,), selection):
                i, j, key, offset, size, pos, length, digest, label, proof = entry
                meta.seek(pos)
                line = meta.read(length)
                checked(
                    hashlib.sha256(line).digest() == digest,
                    "canonical metadata changed",
                )
                row = json.loads(line)
                checked(
                    row["partition"] == part
                    and row["split"] == PARTITIONS[part]
                    and row["id"] == j
                    and row["input_type"] == kind
                    and row["sha256"] == key.hex()
                    and row["reviewed_label"] == label
                    and row["raw_bytes"] == {"offset": offset, "length": size}
                    and fingerprint(row) == proof,
                    "wrong canonical sample",
                )
                frames.seek(offset - corpus.FRAME.size)
                header = frames.read(corpus.FRAME.size)
                checked(
                    header == corpus.FRAME.pack(j, int(label == "attack"), size),
                    "frame mismatch",
                )
                raw = frames.read(size)
                checked(
                    len(raw) == size and hashlib.sha256(raw).digest() == key,
                    "canonical bytes changed",
                )
                yield i, row, raw


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("registry", type=Path)
    parser.add_argument("--view")
    parser.add_argument("--kind", choices=sorted(corpus.INPUTS))
    parser.add_argument("--purpose", choices=sorted(PURPOSES))
    parser.add_argument("--plan", type=Path, help="training roster or acceptance plan")
    parser.add_argument("--plan-sha256")
    parser.add_argument("--order", type=Path)
    parser.add_argument(
        "--replay",
        type=Path,
        help="new destination for filtered replay frames with canonical identifiers",
    )
    args = parser.parse_args()
    if not args.view:
        if (
            args.kind
            or args.purpose
            or args.order
            or args.replay
            or args.plan
            or args.plan_sha256
        ):
            parser.error("missing view")
        print(json.dumps(build(args.root, args.registry), sort_keys=True))
        return
    if not args.kind or not args.purpose:
        parser.error("specify kind and purpose")
    order = corpus.load(args.order)["ordinals"] if args.order else None
    with Registry(args.root, args.registry) as registry:
        selected = registry.rows(
            args.view,
            args.kind,
            args.purpose,
            plan=args.plan,
            plan_sha256=args.plan_sha256,
            order=order,
        )
        summary = collections.Counter()
        h = hashlib.sha256()
        import contextlib

        with contextlib.ExitStack() as stack:
            if args.replay:
                dest = args.replay.resolve()
                checked(
                    not dest.exists() and not dest.is_relative_to(registry.root),
                    "choose a new replay path",
                )
                tmp = (
                    Path(
                        stack.enter_context(
                            tempfile.TemporaryDirectory(dir=dest.parent)
                        )
                    )
                    / "frames"
                )
                output = stack.enter_context(tmp.open("xb"))
            for _, row, raw in selected:
                header = corpus.FRAME.pack(row["id"], row["y"], len(raw))
                h.update(header)
                h.update(raw)
                summary[row["reviewed_label"]] += 1
                if args.replay:
                    output.write(header)
                    output.write(raw)
            if args.replay:
                output.close()
                tmp.chmod(0o600)
                os.link(tmp, dest)
        print(
            json.dumps(
                {
                    "task": args.view,
                    "purpose": args.purpose,
                    "kind": args.kind,
                    "counts": summary,
                    "framed_sha256": h.hexdigest(),
                    "index_sha256": registry.report["index_sha256"],
                },
                sort_keys=True,
            )
        )


if __name__ == "__main__":
    main()
