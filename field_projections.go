package secvec

import "github.com/yaklang/minirehs/ragel"

// labelSyntaxBits is the stored result of the HTTP label projection.
type labelSyntaxBits uint8

// fieldProjections belongs to one complete wire field. No offsets, prefixes,
// decoded subspans or second layers are eligible for its views. The owner
// drops all borrowed slices before a field buffer or a request is reused.
type fieldProjections struct {
	origin       ragel.FieldOrigin
	tokens       tokenObservations
	selection    [2]uint8
	octets       [2]octetTrack
	records      *[2]recordProjection
	layerWords   [4]ragel.LexicalCursor
	layerRecords [4]recordProjection
	layerDone    uint8
	peel         [2]ragel.LiteralView
	peelReady    uint8
	lane         [2]ragel.PercentProjection
	lists        [2]assignmentProjection
	links        [3]referenceField
	inner        [2]referenceField
	labels       [4]labelSyntaxBits

	kept               [2]ragel.PercentProjection
	expanded           [2][]byte
	used               [2]int
	output             [2][3 * maxProofBytes]byte
	meta               *httpFieldMeta
	escaped            [3 * maxProofBytes]byte
	extendedJSON       []byte
	jsonSource         []byte
	jsonUsed, jsonSize int
	jsonTags           uint8
	jsonOK             bool
}

func (v *fieldProjections) reset() {
	v.origin = ragel.FieldOrigin{}
	v.records = nil
	v.layerDone = 0
	v.tokens = tokenObservations{}
	v.peelReady = 0
	v.selection = [2]uint8{}
	v.octets[0].reset()
	v.octets[1].reset()
	v.lane = [2]ragel.PercentProjection{}
	v.kept = [2]ragel.PercentProjection{}
	v.lists[0].ready, v.lists[1].ready = false, false
	v.meta = nil
	v.inner[0].ready, v.inner[1].ready = false, false
	v.labels = [4]labelSyntaxBits{}
	v.links[0].ready, v.links[1].ready, v.links[2].ready = false, false, false
	v.jsonSource = nil
}

func (v *fieldProjections) release() {
	v.reset()
	v.lists = [2]assignmentProjection{}
	v.octets[0].release()
	v.octets[1].release()
	clear(v.escaped[:v.jsonUsed])
	clear(v.extendedJSON)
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
			// Only bind an immutable source owned by the HTTP workspace.
			// Private views can point into temporary stack storage.
			if v.records != nil {
				*slot = base.ProjectLexical(v.output[i][:0], raw, sc, recordWords, &v.layerWords[i])
			} else {
				*slot = base.ProjectBound(v.output[i][:0], raw, sc, v.origin)
			}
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
	if v.records != nil {
		v.kept[i] = slot.ExpandNULWithLexicon(v.expanded[i], recordWords, &v.layerWords[i+2])
	} else {
		v.kept[i] = slot.ExpandNUL(v.expanded[i])
	}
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

func (v *fieldProjections) textRegion(out ragel.RegionOutput, form bool) ([]byte, bool) {
	n := out.Width()
	if v == nil || n > len(v.output[0]) {
		return nil, false
	}
	i, base, accept := 0, containerPlan, uriTextPlan
	if form {
		i, base, accept = 1, formContainerPlan, formTextPlan
	}
	slot := &v.lane[i]
	if _, _, _, known := slot.Read(base); !known {
		if _, _, _, shared := v.lane[1-i].Read(base); shared {
			slot = &v.lane[1-i]
			i = 1 - i
		} else {
			v.used[i] = max(v.used[i], n)
			*slot = base.ProjectRegion(v.output[i][:0], out)
		}
	}
	if b, _, ok, known := slot.Read(accept); known {
		return b, ok
	}
	if b, _, ok, known := v.kept[i].Read(accept); known {
		return b, ok
	}
	if len(v.expanded[i]) < n {
		v.expanded[i] = make([]byte, n)
	}
	v.kept[i] = slot.ExpandNUL(v.expanded[i])
	b, _, ok, _ := v.kept[i].Read(accept)
	return b, ok
}

// A complete raw token proof is independent of header, cookie and argument
// policy. Share only a finished negative analysis, never an eligibility
// check. Decoded tracks and stripped subspans must use another proof.
func (m *httpFieldMeta) encodedProjection(raw []byte, mask *[4]uint64, views *fieldProjections) scalarProof {
	if m != nil && (m.noEncodedProof || (!m.truncated && m.component == httpValueOnly && m.cookieHead.transferExcluded(len(raw), mask))) {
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

// Only a field owner may retain its source until the next handoff.
// A negative size denotes an unmaterialized projection. A failed decode
// is a committed result too, and must not restart on the next consumer.
func (v *fieldProjections) bindJSON(raw []byte) {
	if v != nil && v.jsonSource == nil && len(raw) > 0 && len(raw) <= 16384 {
		v.jsonSource = raw
		v.jsonSize = -1
	}
}

func (v *fieldProjections) json(raw, fallback []byte, benign bool) ([]byte, bool) {
	if len(fallback) == 0 {
		v.bindJSON(raw)
	}
	return v.readJSON(raw, fallback, benign)
}

// readJSON never retains the argument. Temporary, prefixed and nested
// views therefore stay local even when the owning field is projected.
// Independent consumers apply their own policy to the same tags.
func (v *fieldProjections) readJSON(raw, fallback []byte, benign bool) ([]byte, bool) {
	data, tags, ok := v.jsonSpelling(raw, fallback)
	return jsonFieldResult(data, tags, ok, benign)
}

// jsonRecord uses the upload-compatible spelling. Strict consumers
// must check jsonInvalidUnit as well. A malformed escape is conclusive
// for both policies. Bind only a complete transport-owned field.
func (v *fieldProjections) jsonRecord(raw, dst []byte) ([]byte, uint8, bool) {
	v.bindJSON(raw)
	return v.jsonSpelling(raw, dst[:0])
}

func (v *fieldProjections) jsonSpelling(raw, fallback []byte) ([]byte, uint8, bool) {
	if v == nil || len(raw) == 0 || len(fallback) != 0 || len(v.jsonSource) != len(raw) || &v.jsonSource[0] != &raw[0] {
		return decodeJSONSpelling(raw, fallback)
	}
	out := v.escaped[:]
	// A full document can exceed the inline scalar window. Use one
	// bounded request-local allocation only when the owner needs it.
	if len(raw) > len(out) {
		if len(v.extendedJSON) < len(raw) {
			clear(v.extendedJSON)
			v.extendedJSON = make([]byte, 16384)
		}
		out = v.extendedJSON
	}
	if v.jsonSize < 0 {
		data, tags, ok := jsonFieldPlan.Decode(out[:0], raw, nil)
		v.jsonSize, v.jsonTags, v.jsonOK = len(data), tags, ok
		if len(raw) <= len(v.escaped) {
			v.jsonUsed = max(v.jsonUsed, len(data))
		}
	}
	return out[:v.jsonSize:v.jsonSize], v.jsonTags, v.jsonOK
}

// Each spelling owns an independent list of assignment offsets. Neither
// the field role nor a policy result belongs in this projection.
type assignmentProjection struct {
	pairs assignmentRecord
	ready bool
}

// Only the complete wire spelling can also request a case-preserving
// transfer layer. Each list uses the same trim and optional leading
// marker removal before framing. These shorten the field and disable
// transfer sharing, but preserve the canonical list's offsets. Child
// lists and further derived views never inherit this structure.
type assignmentInput struct {
	wire      *fieldProjections
	structure *assignmentProjection
	link      *referenceField
	noToken   bool
	noLF      bool
}

func (v *fieldProjections) assignments(decoded bool) assignmentInput {
	if v == nil {
		return assignmentInput{}
	}
	if decoded {
		return assignmentInput{structure: &v.lists[1], link: &v.links[1]}
	}
	return assignmentInput{wire: v, structure: &v.lists[0], link: &v.links[0]}
}

// formSuffix is used with the full field, or after an unescaped name and
// '='. That prefix has exactly the same byte length in both views. A
// transformed key and a private layer use their own bounded projection.
func (a assignmentInput) formSuffix(field []byte, start int, dst []byte) []byte {
	b, _ := a.formLine(field, start, dst)
	return b
}

// Absence of LF on a full projected spelling also proves absence on
// its suffix. A presence bit on the prefix alone proves nothing.
func (a assignmentInput) formLine(field []byte, start int, dst []byte) ([]byte, bool) {
	if a.wire != nil && len(field) <= len(a.wire.output[0]) && len(field)-start <= len(dst) {
		b, m, ok := a.wire.layer(field, nil, true, formContainerPlan)
		if ok && len(b) >= start {
			return b[start:], !maskHas(&m, '\n')
		}
	}
	if len(field)-start > cap(dst) {
		return field[start:], false
	}
	var seen [4]uint64
	b, ok := formContainerPlan.Decode(dst[:0], field[start:], &seen)
	return b, ok && !maskHas(&seen, '\n')
}

// A reference records only the Minirehs projection for a single complete
// spelling. The field owner binds raw, normalized and case-preserving URI
// text independently. Private slices, trims and nested records use a
// separate reader. Neither role nor a verdict is shared.
type referenceField struct {
	facts ragel.ReferenceFacts
	ready bool
}

func (v *fieldProjections) reference(decoded bool) *referenceField {
	if v == nil {
		return nil
	}
	if decoded {
		return &v.links[1]
	}
	return &v.links[0]
}

func (v *fieldProjections) uriReference() *referenceField {
	if v == nil {
		return nil
	}
	return &v.links[2]
}

func (r *referenceField) read(b []byte) *ragel.ReferenceFacts {
	if !r.ready {
		r.facts = destinationSyntax.Read(b)
		r.ready = true
	}
	return &r.facts
}

func (r *referenceField) navigate(b []byte, use destinationUse) (navigationRef, bool) {
	if r == nil {
		return readNavigation(b, use)
	}
	return projectNavigation(b, r.read(b), use, false)
}

// Only use the URI text projection when the admission cap applies to
// the complete field. A short prefix is a separate decode.
func (v *fieldProjections) navigationText(b []byte, carrier, encoded bool, buf []byte) ([]byte, *referenceField) {
	if carrier && encoded && len(b) <= cap(buf) {
		if dec, ok := v.text(b, nil, nil, false, buf[:0]); ok {
			return dec, v.uriReference()
		}
	}
	return b, v.reference(false)
}
