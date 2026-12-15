"""Fit the HTTP ranking forest with one reviewed target per neutral carrier.

Use a private, independently audited JSON plan with "parents" (the reviewed
training_cohorts JSONL originals), "parents_sha256", "teacher_sha256" (the final
SVSEMR01) and a list of "folds". Each item identifies fold, teacher_folds,
teacher_sha256, observations, observations_sha256, manifest and manifest_sha256.
All file names in this plan are relative to its directory.

For each fold export only its approved same-fold carriers with
    secvec-structure -mode http-semantic -teacher held.svsr < fold.frames > fold.bin
Each matching manifest line supplies id, sha256, partition="training", fold,
parent, context_parents, verified_equal=true, location (1..5 in contextCodes
order), start, end and wire_sha256 of the exact target field. Verify decoding
to the parent bytes and the teacher's actual training membership upstream.
A hash or a matching interval alone does not establish supervision rights.

    python3 train_http_semantic_rank.py plan.json final.svsr out.svhs

To measure attribution under competing fields, set --ranking-weight to add
a within-request loss on positive carriers. --benign-pooling controls the
share of benign loss assigned to the smooth maximum. --view can exclude
request context when testing how location influences evidence selection.
The context and context-sequence views keep request and field information
without teacher scores. Only context-sequence includes raw transitions.
All variants validate the complete export and bind the original teacher.

This command fits a final model. Nested evaluation
requires excluding the outer fold from every teacher and from this fit.
Keep observations, manifests, teachers and the resulting ranking private.
No traffic policy, alert threshold or calibration label enters this fit.
"""

import argparse
import hashlib
import json
import struct
from pathlib import Path

import lightgbm as lgb
import numpy as np
from scipy.special import expit
from threadpoolctl import threadpool_limits

import train_field_rank as encoder
import training_cohorts as cohorts
from training_cohorts import require

WIDTH = 393
# SVHSRF01 feature offsets in http_semantic_features.go. A reduced fit
# still uses the original column numbers in the deployed forest.
VIEWS = {
    "full": tuple(range(WIDTH)),
    "local": (*range(104), *range(161, 191)),
    "wire": tuple(range(88)),
    "context": (*range(88), *range(104, 161), *range(191, 358)),
    "context-sequence": (*range(161), *range(191, 358)),
}
HEADER = struct.Struct("<8sI32s")
REQUEST = struct.Struct("<9I32s")
VALUE = np.dtype(
    [(k, "<u4") for k in ("index", "rank", "start", "end", "location", "container")]
    + [("wire", "V32"), ("x", "<f4", WIDTH)]
)


def digest(data):
    return hashlib.sha256(data).digest()


def checked_file(base, item, name):
    path = (base / item[name]).resolve()
    require(path.is_relative_to(base.resolve()), "file outside the plan directory")
    with path.open("rb") as f:
        actual = hashlib.file_digest(f, "sha256").hexdigest()
    require(actual == item[name + "_sha256"], "changed " + name)
    return path


def unpack(fmt, stream):
    b = stream.read(fmt.size)
    require(len(b) == fmt.size, "truncated semantic export")
    return fmt.unpack(b)


def read_fold(base, item, parents, seen, derived):
    fold = item["fold"]
    observations = checked_file(base, item, "observations")
    manifest = checked_file(base, item, "manifest")
    matrices, anchors, owners, labels, counts = [], [], [], [], []
    ids = set()
    location_codes = np.eye(5, dtype=np.float32)
    containers = np.vstack((np.zeros((1, 5), dtype=np.float32), location_codes))
    with observations.open("rb") as stream, manifest.open("rb") as rows:
        magic, width, teacher = unpack(HEADER, stream)
        require(magic == b"SVHS0001" and width == WIDTH, "unexpected feature format")
        require(teacher.hex() == item["teacher_sha256"], "wrong fold teacher")
        for line in rows:
            r = json.loads(line, object_pairs_hook=cohorts._unique)
            require(isinstance(r, dict), "invalid carrier manifest")
            i, length, n, k, scored, scalars, unavailable, names, partial, sha = unpack(
                REQUEST, stream
            )
            require(
                r.get("partition") == "training"
                and type(r.get("fold")) is int
                and r["fold"] == fold
                and type(r.get("id")) is int
                and i == r["id"]
                and i not in ids
                and sha.hex() == r.get("sha256")
                and sha not in seen,
                "unbound or repeated carrier",
            )
            ids.add(i)
            seen.add(sha)
            owner = cohorts._digest(r, "parent")
            p = parents.get(owner)
            require(
                p is not None and p["fold"] == fold and r.get("verified_equal") is True,
                "missing or cross-fold parent",
            )
            peers = r.get("context_parents")
            require(
                isinstance(peers, list)
                and all(isinstance(k, str) for k in peers)
                and len(set(peers)) == len(peers)
                and all(
                    key in parents
                    and key != owner
                    and parents[key]["fold"] == fold
                    and parents[key]["label"] == "benign"
                    for key in peers
                ),
                "unbound context parent",
            )
            require(
                not partial
                and 0 < scored <= k <= min(n, 32)
                and scored + scalars + unavailable + names == k,
                "partial carrier or invalid field counts",
            )
            payload = stream.read(scored * VALUE.itemsize)
            require(len(payload) == scored * VALUE.itemsize, "truncated values")
            slots = np.frombuffer(payload, VALUE)
            x = slots["x"]
            ranks = slots["rank"]
            require(
                np.isfinite(x).all()
                and (slots["index"] < n).all()
                and len(set(slots["index"])) == scored
                and 1 <= ranks[0] <= ranks[-1] <= k
                and (ranks[1:] > ranks[:-1]).all()
                and (slots["start"] <= slots["end"]).all()
                and (slots["end"] <= length).all()
                and (slots["location"] >= 1).all()
                and (slots["location"] <= 5).all()
                and (slots["container"] <= 5).all()
                and np.array_equal(x[:, 136:141], location_codes[slots["location"] - 1])
                and np.array_equal(x[:, 141:146], containers[slots["container"]])
                and (x[:, 146] == 1).all()
                and (x[:, 358] == scored).all()
                and (x[:, 359] == k - scored).all(),
                "inconsistent field features",
            )
            start, end, loc = r["start"], r["end"], r["location"]
            require(
                all(type(v) is int for v in (start, end, loc))
                and 0 <= start < end <= length
                and 1 <= loc <= 5,
                "invalid target",
            )
            anchor = (
                (slots["start"] == start)
                & (slots["end"] == end)
                & (slots["location"] == loc)
            )
            require(anchor.sum() == 1, "absent or ambiguous field")
            wire = slots["wire"][anchor].tobytes().hex()
            require(
                wire == r.get("wire_sha256")
                and wire != "0" * 64
                and derived.setdefault(wire, owner) == owner,
                "target bytes or parent mismatch",
            )
            matrices.append(x)
            anchors.append(anchor)
            counts.append(scored)
            owners.append(bytes.fromhex(owner))
            labels.append(p["label"] == "attack")
        require(not stream.read(1) and counts, "unmatched or empty fold")
    return (
        np.concatenate(matrices),
        np.concatenate(anchors),
        np.array(counts),
        np.array(owners, "V32"),
        np.array(labels),
    )


def read_inputs(plan_path):
    spec = json.loads(plan_path.read_bytes(), object_pairs_hook=cohorts._unique)
    base = plan_path.parent
    with checked_file(base, spec, "parents").open("rb") as f:
        rows = [json.loads(line, object_pairs_hook=cohorts._unique) for line in f]
    cohorts.plan(rows, balance="parent")
    require(all(r["sha256"] == r["parent"] for r in rows), "originals only")
    parents = {r["parent"]: r for r in rows}
    groups = {r["fold"] for r in rows}
    require(len(groups) >= 2 and len(spec["folds"]) == len(groups), "missing folds")
    seen, teachers, used = set(), {cohorts._digest(spec, "teacher_sha256")}, set()
    derived = {h: h for h in parents}
    blocks = []
    for item in spec["folds"]:
        fold = item["fold"]
        teacher = cohorts._digest(item, "teacher_sha256")
        held = item["teacher_folds"]
        require(
            type(fold) is int
            and fold in groups - used
            and type(held) is list
            and all(type(j) is int for j in held)
            and sorted(held) == sorted(groups - {fold})
            and teacher not in teachers,
            "invalid teacher split",
        )
        used.add(fold)
        teachers.add(teacher)
        blocks.append(read_fold(base, item, parents, seen, derived))
    return tuple(np.concatenate(items) for items in zip(*blocks, strict=True)), spec


def loss(anchor, counts, owners, y, *, ranking_weight=0.0, benign_pooling=0.6):
    """Positive carriers supervise the exact field. Benign carriers also
    penalize a smooth maximum. All variants split their parent's mass."""
    require(
        0 <= ranking_weight <= 1 and 0 <= benign_pooling <= 1, "invalid loss weight"
    )
    unique, first, back, size = np.unique(
        owners, return_index=True, return_inverse=True, return_counts=True
    )
    positive = y[first].sum()
    require(
        0 < positive < len(unique) and np.array_equal(y[first][back], y),
        "inconsistent parent labels",
    )
    n = len(unique)
    weights = np.where(y, 0.2 * n / positive, 0.8 * n / (n - positive)) / size[back]
    i = np.repeat(np.arange(len(y)), counts)
    start = np.cumsum(np.r_[0, counts[:-1]])
    require(np.all(np.add.reduceat(anchor, start) == 1), "expected one target per bag")
    labels = y[i].astype("i4")
    mix = np.where(labels == 0, benign_pooling, 0.0)
    rank = np.where(labels != 0, ranking_weight, 0.0) if ranking_weight else None

    def objective(pred, _dataset):
        p = expit(pred)
        grad = np.where(anchor, p - labels, 0.0)
        hess = np.where(anchor, p * (1 - p), 0.0)
        temperature = 1.6
        m = np.maximum.reduceat(pred, start)
        z = np.exp((pred - m[i]) * temperature)
        total = np.add.reduceat(z, start)
        attention = z / total[i]
        prob = expit(m + np.log(total / counts) / temperature)[i]
        grad = (1 - mix) * grad + mix * attention * prob
        hess = (1 - mix) * hess + mix * (
            attention**2 * prob * (1 - prob)
            + temperature * prob * attention * (1 - attention)
        )
        if rank is not None:
            # -log(attention[target]) / temperature. The peer fields
            # compete for attribution without inheriting a binary label.
            grad += rank * (attention - anchor)
            hess += rank * temperature * attention * (1 - attention)
        return grad * weights[i], hess * weights[i]

    return objective, anchor & (labels != 0)


def train(data, seed, *, ranking_weight=0.0, benign_pooling=0.6):
    x, anchor, counts, owners, y = data
    objective, label = loss(
        anchor,
        counts,
        owners,
        y,
        ranking_weight=ranking_weight,
        benign_pooling=benign_pooling,
    )
    params = {
        "objective": objective,
        "metric": "None",
        "boost_from_average": False,
        "num_leaves": 13,
        "max_depth": 5,
        "min_data_in_leaf": 10,
        "min_sum_hessian_in_leaf": 0.4,
        "max_bin": 96,
        "learning_rate": 0.11,
        "feature_fraction_bynode": 0.9,
        "lambda_l2": 1,
        "num_threads": 1,
        "force_col_wise": True,
        "deterministic": True,
        "seed": seed,
        "verbosity": -1,
    }
    return lgb.train(
        params, lgb.Dataset(x, label=label.astype("i4")), num_boost_round=64
    )


def bundle(teacher, models, *, view="full"):
    require(
        44 <= len(teacher) <= 4 << 20
        and teacher[:12] == struct.pack("<8sI", b"SVSEMR01", 3)
        and digest(teacher[:-32]) == teacher[-32:],
        "invalid teacher envelope",
    )
    require(len(models) in (1, 3, 5), "expected one, three or five forests")
    data = bytearray(struct.pack("<8sI", b"SVHSRM01", len(models))) + digest(teacher)
    for m in models:
        blob = encoder.encode_booster(m, (0, 0, 0), b"SVHSRF01", 400, VIEWS[view])
        data += struct.pack("<I", len(blob)) + blob
    require(len(data) + 32 <= 4 << 20, "model exceeds byte limit")
    return encoder.seal(data)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("plan", type=Path)
    parser.add_argument("teacher", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--seeds", type=int, nargs="+", default=[86])
    parser.add_argument("--view", choices=VIEWS, default="full")
    parser.add_argument("--ranking-weight", type=float, default=0.0)
    parser.add_argument("--benign-pooling", type=float, default=0.6)
    args = parser.parse_args(argv)
    require(
        len(args.seeds) in (1, 3, 5)
        and len(set(args.seeds)) == len(args.seeds)
        and all(0 <= seed < 1 << 31 for seed in args.seeds),
        "expected one, three or five distinct nonnegative int32 seeds",
    )
    with threadpool_limits(limits=1):
        data, spec = read_inputs(args.plan)
        teacher = args.teacher.read_bytes()
        require(digest(teacher).hex() == spec["teacher_sha256"], "wrong final teacher")
        if args.view != "full":
            data = (np.ascontiguousarray(data[0][:, VIEWS[args.view]]), *data[1:])
        models = [
            train(
                data,
                seed,
                ranking_weight=args.ranking_weight,
                benign_pooling=args.benign_pooling,
            )
            for seed in args.seeds
        ]
        out = bundle(teacher, models, view=args.view)
    with args.output.open("xb") as f:
        f.write(out)
    print(
        json.dumps(
            {
                "schema": "SVHSRM01",
                "seeds": args.seeds,
                "view": args.view,
                "ranking_weight": args.ranking_weight,
                "benign_pooling": args.benign_pooling,
                "carriers": len(data[2]),
                "parents": len(np.unique(data[3])),
                "sha256": digest(out).hex(),
            }
        )
    )


if __name__ == "__main__":
    main()
