"""Bounded candidate lookup followed by exact set similarity. No detector scores."""

import collections
import hashlib
import re
import unicodedata
import zlib

PARTS = re.compile(r"\w+|[^\s\w]", re.UNICODE)
NUMBERS = re.compile(r"(?<!\w)(?:0x[a-f\d]+|\d+)(?!\w)")


def tokens(data):
    try:
        decoded = data.decode("utf-8")
    except UnicodeDecodeError:
        # Invalid bytes must not collapse into identical U+FFFD shingles.
        return ["binary:" + hashlib.sha256(data).hexdigest()]
    text = unicodedata.normalize("NFKC", decoded).casefold()
    return PARTS.findall(NUMBERS.sub("#", text))


def shingles(items):
    return {tuple(items[i : i + 3]) for i in range(len(items) - 2)} or {tuple(items)}


def shape(data):
    return hashlib.sha256("\x00".join(tokens(data)).encode()).hexdigest()


class NearIndex:
    """Three-token shingles and bottom-k candidate lookup. Candidates are always verified.

    Shared shingles nominate a pair. Token-set Jaccard similarity decides membership.
    This is approximate retrieval, not a guarantee that every paraphrase is recognized.
    """

    def __init__(self, threshold=0.86, k=6, cap=256):
        if not 0 < threshold <= 1 or k < 1 or cap < 1:
            raise ValueError("invalid similarity settings")
        self.threshold, self.k, self.cap = threshold, k, cap
        self.items = []
        self.buckets = {}
        self.shapes = {}
        self.counts = collections.Counter()

    def add(self, data):
        parts = tokens(data)
        key = hashlib.sha256("\x00".join(parts).encode()).digest()
        if key in self.shapes:
            index = self.shapes[key]
            self.counts["same_shape"] += 1
            return index, "same_shape", 1.0
        grams = shingles(parts)
        # Hash matches are a speed aid, never the final deduplication oracle.
        hashes = sorted({zlib.crc32("\x00".join(g).encode()) for g in grams})[: self.k]
        candidates = set()
        for h in hashes:
            members = self.buckets.get(h, ())
            if len(members) <= self.cap:
                candidates.update(members)
            else:
                self.counts["saturated_bucket_reads"] += 1
        for i in sorted(candidates):
            n, original = self.items[i]
            if min(n, len(grams)) < self.threshold * max(n, len(grams)):
                continue
            peer = shingles(tokens(original))
            common = len(grams & peer)
            ratio = common / (n + len(grams) - common)
            if ratio >= self.threshold:
                self.shapes[key] = i
                self.counts["near"] += 1
                return i, "near", ratio
        index = len(self.items)
        self.shapes[key] = index
        self.items.append((len(grams), data))
        for h in hashes:
            row = self.buckets.setdefault(h, [])
            if len(row) <= self.cap:
                row.append(index)
        self.counts["retained"] += 1
        return index, "new", 0.0
