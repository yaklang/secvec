//go:build minirehs_regions && secvec_training

package secvec

import "github.com/yaklang/minirehs/ragel"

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
func emitChainLayout(row HTTPFeatureObservation, st *ragel.StreamStats, limit int, read func(ragel.TrackKind) (ragel.ChainLayout, bool), emit func(HTTPFeatureObservation) error) error {
	if row.Bytes <= 0 || row.Bytes > limit || row.Bytes != st.BytesTotal {
		return nil
	}
	raw, ok := read(ragel.TrackRaw)
	if !ok || raw.Positions.Incomplete {
		return nil
	}
	a, chosen := raw.Positions, raw
	var x [AuditPositionDim]float32
	x[18] = float32(a.Count)
	if st.HasDecoded {
		decoded, ok := read(ragel.TrackDecoded)
		if !ok || decoded.Positions.Incomplete {
			return nil
		}
		n := decoded.Positions
		x[16], x[19] = 1, float32(n.Count)
		row.Flags |= AuditDecoded
		// Prefer the track with more observations, breaking ties in favor of
		// the canonical spelling. Offsets never mix coordinate systems.
		if n.Count >= a.Count {
			chosen = decoded
			x[17] = 1
		}
		if a.Count > 0 && n.Count > 0 {
			if !raw.Mapped || !decoded.Mapped {
				return nil
			}
			lo, hi := decoded.RawStart, decoded.RawEnd
			left, right := raw.RawStart, raw.RawEnd
			from, to := int(n.FirstFrom), int(n.FirstTo)
			x[20] = 1
			x[21] = contentBit(left == lo && right == hi)
			x[22] = float32(max(0, min(right, hi)-max(left, lo))) / float32(max(right, hi)-min(left, lo))
			x[23] = float32(hi-lo-(to-from)) / float32(hi-lo)
		}
	}

	p := chosen.Positions
	x[3] = float32(chosen.Active)
	if p.Count > 0 {
		i, j, n := int(p.FirstFrom), int(p.FirstTo), chosen.Width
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

		x[10], x[11] = float32(chosen.First), float32(chosen.Last)
		x[12], x[13] = float32(chosen.Before), float32(chosen.After)
		x[14] = contentBit(j > i+1 && x[10] == 5 && chosen.SameEnds)
		x[15] = contentBit(x[12] > 0 && x[12] == x[13])
	}
	row.Stage, row.Vector = "position", x[:]
	return emit(row)
}
