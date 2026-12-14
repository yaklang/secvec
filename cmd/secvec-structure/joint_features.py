"""Common content coordinates for SVSP0028 documents and SVSK0001 fields.

Keep morphology, ordered pairs and language evidence from the declared
view. Add separate relations for a declared interpretation and for its
union with the heuristic tracks. Missing declarations fall back to raw
only for the relation blocks. Position, container identity, prior score,
rank and all outcome flags stay outside the model matrix.
"""

import numpy as np

WIDTH = 336
SLOT = np.dtype(
    {
        "names": [
            "index",
            "flags",
            "component",
            "param",
            "seq",
            "profile",
            "markup",
            "sql",
        ],
        "formats": [
            "<u4",
            "<u4",
            "u1",
            ("<f4", 88),
            ("<f4", 96),
            ("<f4", 96),
            ("<f4", (4, 36)),
            ("<f4", (4, 44)),
        ],
        "offsets": [0, 8, 26, 32, 1728, 2116, 2500, 3076],
        "itemsize": 3780,
    }
)


def project(raw, seq, profile, order, language, markup, sql):
    # A raw projection must exist even when no markup or SQL was seen.
    # Reserve separate coordinates for absence and structural uncertainty
    # in the observation metadata. No missing-observer zeros enter fitting.
    if not (
        np.all(seq[:, 92] == 1)
        and np.all(markup[:, 0, 0] == 1)
        and np.all(sql[:, 0, 32] == 1)
    ):
        raise ValueError("missing ordered or structural observation")
    m = np.where(markup[:, 1, :1] == 1, markup[:, 1], markup[:, 0])[:, 4:]
    q = np.where(sql[:, 1, 32:33] == 1, sql[:, 1], sql[:, 0])
    best_m = np.maximum(np.maximum(m, markup[:, 2, 4:]), markup[:, 3, 4:])
    best_q = np.maximum(np.maximum(q, sql[:, 2]), sql[:, 3])
    x = np.column_stack(
        (
            raw,
            seq[:, 16:32],
            seq[:, 48:64],
            seq[:, 80:88],
            profile[:, 6:17],
            profile[:, 40:60],
            order,
            language,
            m,
            q[:, :32],
            q[:, 36:44],
            best_m,
            best_q[:, :32],
            best_q[:, 36:44],
        )
    )
    if x.shape[1] != WIDTH or not np.isfinite(x).all():
        raise ValueError("invalid joint features")
    return x


def documents(rows):
    n = len(rows)
    x = rows["lex"][:, :88]
    s = rows["seq"][:, 0]
    return project(
        x,
        s,
        x,
        s[:, :32],
        rows["grammar"][:, 0, 0],
        rows["markup"][:, 0].reshape(n, 4, 36),
        rows["sql"][:, 0].reshape(n, 4, 44),
    )


def fields(rows):
    p = rows["profile"]
    if not np.isin(p[:, 44:48], [0, 1]).all():
        raise ValueError("invalid coverage markers")
    # All renderings must pass the identity and partition checks even if
    # fast scalar handling or a syntax budget prevents their use here.
    use = (rows["flags"] & (4 | 64) == 0) & np.all(p[:, 44:48] == 1, axis=1)
    if np.any(rows["flags"][use] & 32 == 0):
        raise ValueError("complete profile without an active observer")
    h = rows["param"][use]
    f = p[use]
    v = h.copy()
    v[:, 6] = f[:, 20]
    v[:, 7] = np.minimum(1, (f[:, 7] + f[:, 8] * (1 - f[:, 19])) * 2.5)
    v[:, 8:10] = f[:, :2]
    v[:, 11:13] = f[:, [3, 9]]
    v[:, 13] = np.minimum(1, f[:, 16] * 1.6)
    v[:, 14] = f[:, 17]
    v[:, 15] = np.minimum(1, f[:, 18] * 1.4)
    v[:, 16] = np.minimum(1, f[:, 14] * 4.5)
    v[:, 40:60] = f[:, 24:44]
    x = project(
        h,
        rows["seq"][use],
        v,
        f[:, 48:80],
        f[:, 80],
        rows["markup"][use],
        rows["sql"][use],
    )
    return x, use
