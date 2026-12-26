package secvec

import "github.com/yaklang/minirehs/ragel"

// fieldProjections belongs to one complete wire field. No offsets, prefixes,
// decoded subspans or second layers are eligible for its views. The owner
// drops all borrowed slices before a field buffer or a request is reused.
type fieldProjections struct {
	lane [2]ragel.PercentProjection

	kept               [2]ragel.PercentProjection
	expanded           [2][]byte
	used               [2]int
	output             [2][3 * maxProofBytes]byte
	meta               *httpFieldMeta
	escaped            [3 * maxProofBytes]byte
	jsonSource         []byte
	jsonUsed, jsonSize int
	jsonTags           uint8
	jsonOK             bool
}

func (v *fieldProjections) reset() {
	v.lane = [2]ragel.PercentProjection{}
	v.kept = [2]ragel.PercentProjection{}
	v.meta = nil
	v.jsonSource = nil
}

func (v *fieldProjections) release() {
	v.reset()
	clear(v.escaped[:v.jsonUsed])
	v.jsonUsed = 0
	for i, n := range v.used {
		clear(v.output[i][:n])
		clear(v.expanded[i])
		v.used[i] = 0
	}
}

// Keep one permissive, case-preserving transport layer for each
// actual plus spelling. Minirehs applies the individual rejection,
// UTF-8 and escaped-NUL policies using its committed decode trace.
// Only a proof that preserves an escaped NUL needs additional storage.
func (v *fieldProjections) layer(raw []byte, sc *ragel.Scratch, form bool, accept *ragel.PercentPlan) ([]byte, [4]uint64, bool) {
	if len(raw) > len(v.output[0]) {
		return nil, [4]uint64{}, false
	}
	i, base := 0, containerPlan
	if form {
		i, base = 1, formContainerPlan
	}
	// The workspace binds projections to the complete field before
	// admission. Private layers and subspans pass a nil receiver and may
	// be backed by stack storage. Do not retain raw here.
	slot := &v.lane[i]
	if _, _, _, known := slot.Read(base); !known {
		if _, _, _, shared := v.lane[1-i].Read(base); shared {
			slot = &v.lane[1-i]
			i = 1 - i
		} else {
			v.used[i] = max(v.used[i], len(raw))
			*slot = base.Project(v.output[i][:0], raw, sc)
		}
	}
	if b, m, ok, known := slot.Read(accept); known {
		return b, m, ok
	}
	if b, m, ok, known := v.kept[i].Read(accept); known {
		return b, m, ok
	}
	if len(v.expanded[i]) < len(raw) {
		v.expanded[i] = make([]byte, len(raw))
	}
	v.kept[i] = slot.ExpandNUL(v.expanded[i])
	b, m, ok, _ := v.kept[i].Read(accept)
	return b, m, ok
}

func (v *fieldProjections) percent(raw []byte, st *ragel.StreamStats, sc *ragel.Scratch, form, text bool) ([]byte, [4]uint64, bool) {
	accept := uriProofPlan
	if form {
		accept = formProofPlan
	}
	if text {
		accept = uriTextPlan
		if form {
			accept = formTextPlan
		}
	}
	return v.layer(raw, sc, form, accept)
}

// A bounded consumer never borrows a truncated result. A prefix-only
// caller uses its original destination when the source exceeds its cap.
func (v *fieldProjections) container(raw []byte, form bool, dst []byte) ([]byte, [4]uint64, bool) {
	p := containerPlan
	if form {
		p = formContainerPlan
	}
	if v != nil && len(raw) <= len(v.output[0]) {
		b, m, ok := v.layer(raw, nil, form, p)
		if len(b) > len(dst) {
			return nil, [4]uint64{}, false
		}
		return b, m, ok
	}
	var mask [4]uint64
	b, ok := p.Decode(dst[:0:len(dst)], raw, &mask)
	return b, mask, ok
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
	return m.encodedProjection(raw, mask, nil)
}

func (m *httpFieldMeta) encodedProjection(raw []byte, mask *[4]uint64, views *fieldProjections) scalarProof {
	if m != nil && m.noEncodedProof {
		return scalarProof{}
	}
	p := encodedProjection(raw, mask, views)
	if m != nil && p.family == "" {
		m.noEncodedProof = true
	}
	return p
}

func (v *fieldProjections) encodedMasked(raw []byte, mask *[4]uint64) scalarProof {
	if v == nil {
		return encodedScalarMasked(raw, mask)
	}
	return v.meta.encodedProjection(raw, mask, v)
}

// json shares only the complete outer JSON string of the current field.
// Each consumer applies its own tag policy even on an already decoded view.
func (v *fieldProjections) json(raw, fallback []byte, benign bool) ([]byte, bool) {
	if v == nil || len(raw) == 0 || len(raw) > len(v.escaped) || len(fallback) != 0 {
		return decodeJSONField(raw, fallback, benign)
	}
	if v.jsonSource == nil {
		v.jsonSource = raw
		data, tags, ok := jsonFieldPlan.Decode(v.escaped[:0], raw, nil)
		v.jsonSize, v.jsonTags, v.jsonOK = len(data), tags, ok
		v.jsonUsed = max(v.jsonUsed, len(data))
	} else if len(v.jsonSource) != len(raw) || &v.jsonSource[0] != &raw[0] {
		return decodeJSONField(raw, fallback, benign)
	}
	return jsonFieldResult(v.escaped[:v.jsonSize:v.jsonSize], v.jsonTags, v.jsonOK, benign)
}
