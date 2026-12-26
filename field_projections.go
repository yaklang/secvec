package secvec

import "github.com/yaklang/minirehs/ragel"

// fieldProjections belongs to one complete wire field. No offsets, prefixes,
// decoded subspans or second layers are eligible for its views. The owner
// drops all borrowed slices before a field buffer or a request is reused.
type fieldProjections struct {
	lane   [2]ragel.PercentProjection
	used   [2]int
	output [2][3 * maxProofBytes]byte
	meta   *httpFieldMeta
}

func (v *fieldProjections) reset() {
	v.lane = [2]ragel.PercentProjection{}
	v.meta = nil
}

func (v *fieldProjections) release() {
	v.reset()
	for i, n := range v.used {
		clear(v.output[i][:n])
		v.used[i] = 0
	}
}

// The proof spelling preserves escaped NULs. Minirehs can also serve the
// stricter text view from it, including conclusive UTF-8/NUL rejections.
// A literal plus requires separate form and URI projections.
func (v *fieldProjections) percent(raw []byte, st *ragel.StreamStats, sc *ragel.Scratch, form, text bool) ([]byte, [4]uint64, bool) {
	i, primary, accept := 0, uriProofPlan, uriTextPlan
	if form && (st == nil || st.BytesTotal != len(raw) || maskHas(&st.RawByteMask, '+')) {
		i, primary, accept = 1, formProofPlan, formTextPlan
	}
	if !text {
		accept = primary
	}
	slot := &v.lane[i]
	if b, m, ok, known := slot.Read(accept); known {
		return b, m, ok
	}
	v.used[i] = max(v.used[i], len(raw))
	*slot = primary.Project(v.output[i][:0], raw, sc)
	b, m, ok, _ := slot.Read(accept)
	return b, m, ok
}

func (v *fieldProjections) text(raw []byte, st *ragel.StreamStats, sc *ragel.Scratch, form bool, fallback []byte) ([]byte, bool) {
	if v == nil || len(raw) > len(v.output[0]) {
		return fieldPercentText(sc, raw, form, fallback)
	}
	b, _, ok := v.percent(raw, st, sc, form, true)
	return b, ok
}

// A complete raw token proof is independent of header, cookie and argument
// policy. Share only a finished negative analysis, never an eligibility
// check. Decoded tracks and stripped subspans must use another proof.
func (m *httpFieldMeta) encodedRaw(raw []byte) scalarProof {
	return m.encodedRawMasked(raw, nil)
}

func (m *httpFieldMeta) encodedRawMasked(raw []byte, mask *[4]uint64) scalarProof {
	if m != nil && m.noEncodedProof {
		return scalarProof{}
	}
	p := encodedScalarMasked(raw, mask)
	if m != nil && p.family == "" {
		m.noEncodedProof = true
	}
	return p
}

func (v *fieldProjections) encodedMasked(raw []byte, mask *[4]uint64) scalarProof {
	if v == nil {
		return encodedScalarMasked(raw, mask)
	}
	return v.meta.encodedRawMasked(raw, mask)
}
