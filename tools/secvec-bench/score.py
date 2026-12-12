"""Grade offline secvec-replay JSONL and compare two revisions on identical rows.

Examples:
  secvec-replay -mode http -input-sha256 -field-names -all-fields < crs_fields.bin > run.jsonl
  python3 score.py B04 --corpus crs_fields --rows run.jsonl --revision v2 --out run.json
  python3 score.py B07 --framed dev.bin --dataset wcp --positive-label attack \
    --rows new.jsonl --revision new --previous old.jsonl --previous-revision old --diff delta.jsonl
  python3 score.py B12 --corpus protocol --rows current.jsonl --revision v2 \
    --previous crs.jsonl --previous-summary crs.json --previous-revision crs4

Run only on licensed local data. Replays with field names and row diffs are private.
Use performance.py for B11. Additional comparison keys are listed by --help.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
from collections import Counter, defaultdict
from contextlib import ExitStack, contextmanager
from pathlib import Path

from bench_metrics import Scores, match_fields, projection, validate
from corpus import (
    CONFIDENCE,
    COVERAGE,
    LABELS,
    check_field,
    dump,
    file_sha,
    frames,
    load,
    manifest,
    rows,
    sha,
    stable,
)

SCHEMA = "secvec.benchmark.v1"
CATALOG = {
    "B01": "Payload classification and family",
    "B02": "Difficult benign controls",
    "B03": "HTTP position pairs",
    "B04": "Local field extraction and ranking",
    "B05": "Protocol coverage",
    "B06": "Encoding and normalization",
    "B07": "WCP development",
    "B08": "External sources",
    "B09": "CSIC and profile comparisons",
    "B10": "Isolated business holdout",
    "B11": "Single-worker performance",
    "B12": "Same-frame offline reference",
}


@contextmanager
def publish(path):
    """Write only complete reports, never overwrite a prior observation."""
    if path.exists():
        raise FileExistsError(path)
    with tempfile.NamedTemporaryFile(dir=path.parent, mode="wb") as f:
        yield f
        f.flush()
        os.link(f.name, path)


def _reject_nonfinite(value):
    raise ValueError("non-finite JSON number")


def _strict_pairs(items):
    obj = dict(items)
    if len(obj) != len(items):
        raise ValueError("duplicate JSON key")
    return obj


def read_jsonl(path):
    with path.open("rb") as stream:
        for n, line in enumerate(stream):
            try:
                row = json.loads(line, parse_constant=_reject_nonfinite, object_pairs_hook=_strict_pairs)
            except (ValueError, UnicodeDecodeError):
                raise ValueError(f"invalid JSON at result {n}") from None
            if not isinstance(row, dict) or not row:
                raise ValueError(f"invalid or empty object at result {n}")
            yield row


def legacy(args):
    for idx, y, off, raw in frames(args.framed):
        yield (
            {
                "id": idx,
                "y": y,
                "sha256": sha(raw),
                "raw_bytes": {"offset": off, "length": len(raw)},
                "split": "development",
                "input_type": args.mode,
                "source_group": args.dataset,
                "application_group": "unknown",
                "reviewed_label": args.positive_label if y else args.negative_label,
                "original_label": str(y),
                "label_confidence": "unreviewed",
                "expected_coverage": "unspecified",
                "field_annotations": [],
            },
            raw,
        )


def attach(records, sidecar):
    """Attach validated, ordered audit labels without changing the source projection."""
    for n, ((r, b), a) in enumerate(zip(records, read_jsonl(sidecar), strict=True)):
        if (
            any(a.get(k) != r[k] or type(a[k]) is not type(r[k]) for k in ("id", "y", "sha256"))
            or a.get("reviewed_label") not in LABELS
        ):
            raise ValueError(f"audit row mismatch at {n}")
        if r["split"] != "development" or a.get("split") != "development" or not a.get("original_label"):
            raise ValueError("an audit sidecar requires original labels and development scope")
        if a.get("input_type", r["input_type"]) != r["input_type"]:
            raise ValueError("audit type differs from input")
        if "source_id" in r and any(
            a.get(k, r[k]) != r[k]
            for k in ("source_id", "source_group", "application_group", "original_label")
        ):
            raise ValueError("an audit cannot change the published origin")
        if (
            a.get("label_confidence", r["label_confidence"]) not in CONFIDENCE
            or a.get("expected_coverage", r["expected_coverage"]) not in COVERAGE
        ):
            raise ValueError("invalid audit coverage or confidence")
        for k in (
            "original_label",
            "reviewed_label",
            "source_group",
            "application_group",
            "label_confidence",
            "expected_coverage",
            "metadata",
        ):
            if k in a:
                r[k] = a[k]
        if a.get("field_annotations"):
            for f in a["field_annotations"]:
                check_field(b, f)
            r["field_annotations"] = a["field_annotations"]
        yield r, b


def dataset(args):
    if args.corpus:
        # Read the split and enforce the blind freeze before opening
        # the data files. Verify the full manifest before returning.
        m = load(f"{args.corpus}.manifest.json")
        desc = {
            "version": m["version"],
            "input_type": m["input_type"],
            "split": m["split"],
            "manifest_sha256": file_sha(f"{args.corpus}.manifest.json"),
            "sha256": m["files"]["bin"]["sha256"],
            "rows": m["rows"],
        }
        data = rows(args.corpus)
    else:
        # Published inputs carry their own split and provenance. Legacy
        # framing would silently call them development data.
        if any(p.with_suffix(".manifest.json").exists() for p in (args.framed, args.framed.resolve())):
            raise ValueError("use --corpus for manifest-backed inputs")
        if not args.dataset or not args.positive_label:
            raise ValueError("legacy input requires --dataset and --positive-label")
        if args.benchmark == "B09" and args.positive_label == "attack" and not args.labels:
            raise ValueError("mixed CSIC anomalous labels require a separate audit to count as attacks")
        desc = {
            "version": args.dataset,
            "input_type": args.mode,
            "split": "development",
            "sha256": file_sha(args.framed),
            "positive_label": args.positive_label,
            "negative_label": args.negative_label,
        }
        data = legacy(args)
    if args.labels:
        if desc["split"] != "development":
            raise ValueError("audit labels require development data")
        desc["labels_sha256"] = file_sha(args.labels)
        extras = Path(str(args.labels) + ".manifest.json")
        if extras.exists():
            note = load(extras)
            if (
                note["sha256"] != desc["labels_sha256"]
                or note["base_sha256"] != desc["sha256"]
                or note.get("base_manifest_sha256", desc.get("manifest_sha256"))
                != desc.get("manifest_sha256")
            ):
                raise ValueError("audit manifest mismatch")
        data = attach(data, args.labels)
    if args.benchmark == "B01" and desc["input_type"] != "payload":
        raise ValueError("B01 requires Payload inputs")
    if args.benchmark not in ("B01", "B02", "B08") and desc["input_type"] != "http":
        raise ValueError("HTTP inputs required")
    if args.benchmark == "B10" and desc["split"] != "blind":
        raise ValueError("B10 requires an isolated blind manifest")
    if desc["split"] == "blind":
        if not args.freeze:
            raise ValueError("supply the precommitted evaluation --freeze file for a blind split")
        lock = load(args.freeze)
        if lock.get("revision") != args.revision or desc["manifest_sha256"] not in lock.get("manifests", []):
            raise ValueError("frozen candidate or manifest does not match")
        if not args.config or lock.get("config_sha256") != file_sha(args.config):
            raise ValueError("supply matching frozen --config settings")
        if args.previous and (
            lock.get("previous_revision") != args.previous_revision
            or not args.previous_config
            or lock.get("previous_config_sha256") != file_sha(args.previous_config)
        ):
            raise ValueError("unfrozen previous revision or settings")
        desc["freeze_sha256"] = file_sha(args.freeze)
    if args.corpus and manifest(args.corpus) != m:
        raise ValueError("corpus manifest changed")
    return desc, data


def run_meta(source, revision, summary, desc, config):
    m = {"revision": revision, "rows_sha256": file_sha(source)}
    if config:
        m["config_sha256"] = file_sha(config)
    if summary:
        records = list(read_jsonl(summary))
        if not records or any(s.get("input_sha256") != desc["sha256"] for s in records):
            raise ValueError("benchmark summary input digest mismatch")
        s = records[0]
        if any(
            t.get("requests") != s["requests"]
            or t.get("settings") != s.get("settings")
            or t.get("schema") != s.get("schema")
            for t in records
        ):
            raise ValueError("inconsistent summary cardinality")
        if any(t.get("rows_sha256", m["rows_sha256"]) != m["rows_sha256"] for t in records):
            raise ValueError("benchmark summary row digest mismatch")
        m.update(
            summary_sha256=file_sha(summary),
            requests=s["requests"],
            rows_bound=bool(s.get("rows_sha256")),
            settings=s.get("settings"),
            versions=s.get("versions"),
            schema=s.get("schema"),
        )
    return m


def check_record(rec, row, meta, n):
    for key, expected in (("id", rec["id"]), ("y", rec["y"]), ("bytes", rec["raw_bytes"]["length"])):
        if type(row.get(key)) is not int or row[key] != expected:
            raise ValueError(f"{key} mismatch at result {n}")
    if row.get("mode", rec["input_type"]) != rec["input_type"]:
        raise ValueError(f"mode mismatch at result {n}")
    if "input_sha256" in row:
        if row["input_sha256"] != rec["sha256"]:
            raise ValueError(f"input digest mismatch at result {n}")
    elif not meta.get("rows_bound"):
        raise ValueError("use secvec-replay -input-sha256 or a bound benchmark summary")
    validate(row, n)


def rank_list(value):
    items = sorted({int(r) for r in value.split(",")})
    if not items or items[0] < 1 or len(items) > 128:
        raise argparse.ArgumentTypeError("supply 1 to 128 positive ranks")
    return items


def evaluate(args, delta=None):
    desc, data = dataset(args)
    score_ranks = args.benchmark == "B04" or args.selection
    paired = args.benchmark in ("B03", "B06")
    if bool(args.previous) != bool(args.previous_revision):
        raise ValueError("supply both --previous and --previous-revision")
    if args.benchmark == "B12" and not args.previous:
        raise ValueError("B12 requires paired engines")
    if not args.previous and (args.diff or args.previous_summary or args.previous_config):
        raise ValueError("baseline results are required")
    inputs = [data, read_jsonl(args.rows)]
    current = run_meta(args.rows, args.revision, args.summary, desc, args.config)
    after = Scores(args.ranks, paired)
    transitions = defaultdict(Counter)
    changed = Counter()
    if args.previous:
        inputs.append(read_jsonl(args.previous))
        prev = run_meta(
            args.previous, args.previous_revision, args.previous_summary, desc, args.previous_config
        )
        before = Scores(args.ranks, paired)
    timings = None
    if args.benchmark == "B12":
        # A replay is a decision trace. Only benchmark -rows artifacts with
        # corresponding, validated summaries can support timing comparisons.
        from performance import Run, paired_conditions, track_completion

        completion = Counter()

        timings = [
            Run(summary, path, revision, desc["sha256"]) if summary else None
            for summary, path, revision in (
                (args.summary, args.rows, args.revision),
                (args.previous_summary, args.previous, args.previous_revision),
            )
        ]
    for n, ((rec, raw), row, *prior) in enumerate(zip(*inputs, strict=True)):
        check_record(rec, row, current, n)
        selection = match_fields(rec, row, raw) if score_ranks else []
        after.add(rec, row, selection)
        if not prior:
            continue
        old = prior[0]
        check_record(rec, old, prev, n)
        if timings:
            track_completion(completion, row, old)
            for run, record in zip(timings, (row, old)):
                if run is not None:
                    run.check(record, n, rec["id"], rec["y"], raw)
        old_selection = match_fields(rec, old, raw) if score_ranks and args.benchmark != "B12" else []
        before.add(rec, old, old_selection)
        a, b = projection(old, old_selection), projection(row, selection)
        transitions[rec["reviewed_label"]][f"{a['decision']}->{b['decision']}"] += 1
        if a == b:
            continue
        changed["any"] += 1
        for k in a.keys() | b.keys():
            if a.get(k) != b.get(k):
                changed[k] += 1
        if delta:
            delta.write(
                dump(
                    {
                        "ordinal": n,
                        "id": rec["id"],
                        "sha256": rec["sha256"],
                        "label": rec["reviewed_label"],
                        "before": a,
                        "after": b,
                    }
                )
                + b"\n"
            )
    count = after.total["rows"]
    if count == 0:
        raise ValueError("empty dataset")
    if args.benchmark in ("B03", "B06") and not after.pairs:
        raise ValueError("matched role or normalization benchmark requires annotated pair groups")
    if args.benchmark == "B05" and not after.coverage:
        raise ValueError("protocol benchmark requires coverage expectations")
    if score_ranks and not after.selection.data:
        raise ValueError("no annotated selectors")
    for m in [current, prev] if args.previous else [current]:
        if "requests" in m and m["requests"] != count:
            raise ValueError("summary count mismatch")
    desc["rows"] = count
    result = {
        "schema": SCHEMA,
        "benchmark": args.benchmark,
        "task": CATALOG[args.benchmark],
        "dataset": desc,
        "tool_sha256": stable(
            {p: file_sha(Path(__file__).with_name(p)) for p in ("score.py", "bench_metrics.py", "corpus.py")}
        ),
        "run": current,
        "metrics": after.results(),
        "rules": {
            "units": "fractions",
            "positive": "reviewed attack only",
            "negative": "reviewed benign only",
            "incomplete": "retained in denominators, never passed",
            "review": "never counted as an alert",
            "rank": "1-based among actually retained fields",
            "usable_rank": "excludes a broken or truncated selected component",
            "intervals": "row-level Wilson intervals, paired or templated examples can be dependent",
        },
    }
    if args.previous:
        result.update(
            previous=prev,
            previous_metrics=before.results(),
            comparison={"changed": dict(changed), "disposition_transitions": transitions},
        )
    if timings:
        reports = [run.results() if run is not None else None for run in timings]
        result["tool_sha256"] = stable(
            {"grader": result["tool_sha256"], "timing": file_sha(Path(__file__).with_name("performance.py"))}
        )
        result["performance_comparison"] = all(timings)
        if all(timings):
            result["timing"] = {
                "conditions": paired_conditions(*timings, completion),
                "current": reports[0],
                "previous": reports[1],
            }
        else:
            result["timing"] = {"scope": "decisions_only", "reason": "both benchmark summaries are required"}
    return result


def options():
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("benchmark", choices=[k for k in CATALOG if k != "B11"])
    ds = parser.add_mutually_exclusive_group(required=True)
    ds.add_argument("--corpus", type=Path, help="versioned corpus path, without .bin")
    ds.add_argument("--framed", type=Path, help="legacy >IBI data with explicit labels")
    parser.add_argument("--dataset", help="legacy dataset name and revision")
    parser.add_argument("--mode", choices=("payload", "http"), default="http")
    parser.add_argument("--positive-label", choices=sorted(LABELS))
    parser.add_argument("--negative-label", choices=sorted(LABELS), default="benign")
    parser.add_argument("--labels", type=Path, help="ordered source audit for development inputs")
    parser.add_argument("--freeze", type=Path, help="precommitted blind revision and manifests")
    parser.add_argument("--rows", required=True, type=Path)
    parser.add_argument("--revision", required=True, help="commit or binary SHA-256")
    parser.add_argument("--config", type=Path, help="hash only, e.g. replay settings JSON")
    parser.add_argument("--summary", type=Path, help="bound Coraza summary")
    parser.add_argument("--previous", type=Path, help="baseline replay JSONL")
    parser.add_argument("--previous-summary", type=Path)
    parser.add_argument("--previous-config", type=Path)
    parser.add_argument("--previous-revision")
    parser.add_argument("--ranks", type=rank_list, default=rank_list("1,2,3,4,6,8,12,16"))
    parser.add_argument("--selection", action="store_true", help="grade local selections outside B04")
    parser.add_argument("--out", type=Path, help="new report file, defaults to stdout")
    parser.add_argument("--diff", type=Path, help="write changed rows to a new local JSONL file")
    return parser


def main():
    args = options().parse_args()
    os.umask(0o077)
    with ExitStack() as stack:
        output = stack.enter_context(publish(args.out)) if args.out else sys.stdout.buffer
        delta = stack.enter_context(publish(args.diff)) if args.diff else None
        result = evaluate(args, delta)
        output.write(dump(result) + b"\n")


if __name__ == "__main__":
    main()
