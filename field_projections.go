package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/vecplan"
)

// fieldProjections belongs to one complete wire field. No offsets, prefixes,
// decoded subspans or second layers are eligible for its views. The owner
// drops all borrowed slices before a field buffer or a request is reused.
type fieldProjections struct {
	origin       ragel.FieldOrigin
	tokens       tokenObservations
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
	labels       vecplan.LabelViews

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
	v.octets[0].reset()
	v.octets[1].reset()
	v.lane = [2]ragel.PercentProjection{}
	v.kept = [2]ragel.PercentProjection{}
	v.lists[0].ready, v.lists[1].ready = false, false
	v.meta = nil
	v.inner[0].ready, v.inner[1].ready = false, false
	v.labels.Reset()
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

// A bounded consumer never borrows a truncated result. A prefix-only
// caller uses its original destination when the source exceeds its cap.
func (v *fieldProjections) container(raw []byte, form bool, dst []byte) ([]byte, [4]uint64, bool) {
	p := containerPlan
	if form {
		p = formContainerPlan
	}
	var mask [4]uint64
	b, ok := p.Decode(dst[:0:len(dst)], raw, &mask)
	return b, mask, ok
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
	parts     partDecision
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
	src := field[start:]
	if len(src) > cap(dst) {
		return src, false
	}
	if findByte(src, '%') < 0 && findByte(src, '+') < 0 {
		return src, findByte(src, '\n') < 0
	}
	var seen [4]uint64
	b, ok := formContainerPlan.Decode(dst[:0], src, &seen)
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

func (r *referenceField) read(b []byte) *ragel.ReferenceFacts {
	if !r.ready {
		r.facts = destinationSyntax.Read(b)
		r.ready = true
	}
	return &r.facts
}
