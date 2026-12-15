"""Train-side diagnostics for lexical, syntax and context projections.

Use one row per eligible parent. Pass only training observations, an
independently assigned binary label, a source group and (optionally) a
score obtained out of fold. Identifiers and scores are conditioning
variables, never features. The output has no row identifiers or text.

The plug-in information estimates are descriptive, in bits per row.
Sparse cells inflate them. Check support, the within-stratum permutation
control and the results of model ablations on held-out groups.
"""

from __future__ import annotations

from bisect import bisect_right
from collections import Counter, defaultdict
from math import fsum, isfinite, log2
from random import Random


def _bins(values, count):
    """Empirical cuts, keeping ties together and preserving sparse tails."""
    if type(count) is not int or not 2 <= count <= 64:
        raise ValueError("expected 2 to 64 bins")
    order = sorted(values)
    cuts = {order[len(order) * i // count] for i in range(1, count)}
    # A rare activation can otherwise disappear into one constant bin.
    cuts.discard(order[0])
    if not cuts and order[-1] != order[0]:
        cuts.add(order[bisect_right(order, order[0])])
    cuts = sorted(cuts)
    return [bisect_right(cuts, x) for x in values]


def _information(x, y, z):
    """Return I(X, Y | Z) and rows where Y varies within Z."""
    xyz = Counter(zip(x, y, z, strict=True))
    xz, yz, nz = Counter(), Counter(), Counter()
    for (a, b, c), n in xyz.items():
        xz[a, c] += n
        yz[b, c] += n
        nz[c] += n
    terms = (
        n * log2((n * nz[c]) / (xz[a, c] * yz[b, c])) for (a, b, c), n in xyz.items()
    )
    informative = sum(n for (_, c), n in yz.items() if n < nz[c])
    return max(0.0, fsum(terms) / len(x)), informative


def _groups(labels):
    groups = defaultdict(list)
    for i, group in enumerate(labels):
        if group is None or group == "":
            raise ValueError("missing group")
        groups[group].append(i)
    return groups.values()


def permutation(groups, seed):
    """Reassign a whole feature block jointly within each supplied stratum.

    Strata must be defined independently of the target. For example, use
    an origin and a coarse out-of-fold score. Singletons are unchanged.
    The caller must report how many values actually changed.
    """
    rng = Random(seed)
    indices = list(range(len(groups)))
    for members in _groups(groups):
        shuffled = members.copy()
        rng.shuffle(shuffled)
        for i, j in zip(members, shuffled, strict=True):
            indices[i] = j
    return indices


def _column(values, n):
    xs = list(values)
    if len(xs) != n or not all(type(x) in (int, float) and isfinite(x) for x in xs):
        raise ValueError("expected one finite numeric value per row")
    return xs


class FeatureAudit:
    """Fit quantiles and information estimates within one training partition."""

    def __init__(
        self, labels, sources, *, baseline=None, bins=8, seeds=(86, 802, 464, 71, 12)
    ):
        self.y = list(labels)
        self.source = list(sources)
        n = len(self.y)
        if (
            len(self.source) != n
            or any(type(y) not in (int, bool) for y in self.y)
            or set(self.y) != {0, 1}
        ):
            raise ValueError("two binary classes and one source per row required")
        self.bins = bins
        self.constant = [0] * n
        self.source_counts = len(_groups(self.source))
        if baseline is not None:
            scores = _column(baseline, n)
            if any(not 0 <= x <= 1 for x in scores):
                raise ValueError("expected out-of-fold scores in [0,1]")
            self.strata = _bins(scores, bins)
        else:
            self.strata = self.constant
        self.joint = list(zip(self.source, self.strata, strict=True))
        self.seeds = tuple(seeds)
        if (
            not self.seeds
            or len(set(self.seeds)) != len(self.seeds)
            or any(type(s) is not int for s in self.seeds)
        ):
            raise ValueError("distinct integer seeds required")
        self.controls = []
        for seed in self.seeds:
            order = permutation(self.joint, seed)
            self.controls.append([self.y[j] for j in order])

    def column(self, values):
        """Support, confounding and incremental information for one coordinate."""
        xs = _column(values, len(self.y))
        active = [i for i, v in enumerate(xs) if v != 0]
        x = _bins(xs, self.bins)

        def information(given):
            bits, support = _information(x, self.y, given)
            return {"bits": bits, "mixed_label_rows": support}

        control = [_information(x, y, self.joint)[0] for y in self.controls]
        return {
            "rows": len(xs),
            "sources": self.source_counts,
            "distinct": len(set(xs)),
            "bins": len(set(x)),
            "active": len(active),
            "active_positive": sum(self.y[i] for i in active),
            "active_sources": len({self.source[i] for i in active}),
            "label": information(self.constant),
            "label_given_score": information(self.strata),
            "label_given_source": information(self.source),
            "label_given_both": information(self.joint),
            "source_given_label_bits": _information(x, self.source, self.y)[0],
            "permuted_given_both_bits": control,
        }

    def interaction(self, a, b):
        """Joint information, unique increments and signed interaction.

        Positive excess means that the pair is more informative together
        than the sum of its marginals after conditioning. This does not
        demonstrate a causal effect.
        """
        n = len(self.y)
        x, y = (_bins(_column(c, n), self.bins) for c in (a, b))
        left, right, both = (
            _information(col, self.y, self.joint)[0]
            for col in (x, y, list(zip(x, y, strict=True)))
        )
        return {
            "joint_bits": both,
            "left_increment_bits": max(0.0, both - right),
            "right_increment_bits": max(0.0, both - left),
            "excess_bits": both - left - right,
        }
