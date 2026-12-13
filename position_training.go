//go:build minirehs_regions && secvec_training

package secvec

import (
	"math/bits"

	"github.com/yaklang/minirehs/ragel"
)

// AuditPositionDim is the width of the position stage, version 1. It has
// no effect on any model layout. The stage is sparse. A missing row
// must not be interpreted as a scan with no hits.
const AuditPositionDim = 24

// Slots 0..3 describe distinct ends, disjoint spans, hit density and
// active chains (including partial ones). 4..9 locate the first and last
// hit and measure pair distance and adjacent gap variance, divided by
// length and length squared respectively. Count <2 or <3 marks the last
// two statistics unavailable. 10..15 describe boundary roles and symmetry.
// 16..23 distinguish track choice, raw and decoded counts, and alignment.
// No category scores or predictions are observed here.
func emitChainLayout(row HTTPFeatureObservation, sc *ragel.Scratch, raw []byte, limit int, emit func(HTTPFeatureObservation) error) error {
	const r, d = ragel.TrackRaw, ragel.TrackDecoded
	s := &sc.Stats
	a, ok := sc.TrackChainPositions(r)
	if !ok || a.Incomplete || s.BytesTotal != len(raw) || len(raw) == 0 || len(raw) > limit {
		return nil
	}
	tr, p, b := r, a, raw
	var x [AuditPositionDim]float32
	x[18] = float32(a.Count)
	if s.HasDecoded {
		n, ok := sc.TrackChainPositions(d)
		if !ok || n.Incomplete || s.NormLen == 0 {
			return nil
		}
		x[16], x[19] = 1, float32(n.Count)
		row.Flags |= AuditDecoded
		// Prefer the track with the most observations, then the canonical
		// spelling. Never concatenate raw positions with decoded positions.
		if n.Count >= a.Count {
			tr, p, b = d, n, sc.NormBytes()
			x[17] = 1
		}
		if a.Count > 0 && n.Count > 0 {
			from, to := int(n.FirstFrom), int(n.FirstTo)
			if from < 0 || to <= from || to > s.NormLen {
				return nil
			}
			lo, hi := sc.NormRawRange(from, to)
			left, right := int(a.FirstFrom), int(a.FirstTo)
			if lo < 0 || hi <= lo || hi > len(raw) || left < 0 || right <= left || right > len(raw) {
				return nil
			}
			x[20] = 1
			x[21] = contentBit(left == lo && right == hi)
			x[22] = float32(max(0, min(right, hi)-max(left, lo))) / float32(max(right, hi)-min(left, lo))
			x[23] = float32(hi-lo-(to-from)) / float32(hi-lo)
		}
	}
	for _, m := range sc.TrackActiveChainWords(tr) {
		x[3] += float32(bits.OnesCount64(m))
	}
	if p.Count > 0 {
		i, j, n := int(p.FirstFrom), int(p.FirstTo), len(b)
		if i < 0 || j <= i || j > n || int(p.LastTo) > n || p.LastTo < p.FirstTo {
			return nil
		}
		x[0], x[1] = float32(p.Count), float32(p.Disjoint)
		x[2] = x[0] / float32(n)
		x[4] = float32(i) / float32(n)
		x[5] = float32(n-j) / float32(n)
		x[6] = float32(j-i) / float32(n)
		x[7] = float32(p.LastTo-p.FirstTo) / float32(n)
		if v, ok := p.MeanDistance(); ok {
			x[8] = float32(v / float64(n))
		}
		if v, ok := p.GapVariance(); ok {
			x[9] = float32(v / (float64(n) * float64(n)))
		}
		x[10], x[11] = layoutRole(b[i]), layoutRole(b[j-1])
		if i > 0 {
			x[12] = layoutRole(b[i-1])
		}
		if j < n {
			x[13] = layoutRole(b[j])
		}
		x[14] = contentBit(j > i+1 && x[10] == 5 && b[i] == b[j-1])
		x[15] = contentBit(x[12] > 0 && x[12] == x[13])
	}
	row.Stage, row.Vector = "position", x[:]
	return emit(row)
}

// Zero denotes a missing neighbor. Non-ASCII bytes remain unclassified.
func layoutRole(c byte) float32 {
	switch {
	case isASCIIAlphaByte(c):
		return 1
	case c >= '0' && c <= '9':
		return 2
	case c >= 128:
		return 3
	}
	switch c {
	case ' ', '\n', '\r', '\t':
		return 4
	case ';', '|', '&', ',', ':', '/', '.', '-', '_':
		return 5
	case 39, '"', 96:
		return 6
	case '(', ')', '[', ']', '<', '>', '{', '}':
		return 7
	}
	return 8
}
