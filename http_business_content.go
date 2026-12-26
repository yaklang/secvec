//go:build minirehs_regions

package secvec

import (
	"math/bits"

	"github.com/yaklang/minirehs/ragel"
)

// Content centers use the same width as the transport-aware centers.
// 0..15 represent value shapes, 16..31 shapes of locally bound partners.
// Generic field roles occupy 32..39 and two transport-only coordinates.
// The old morphology block stores speaker and content combinations.
// Keep key, relation, unpaired, type and same-object edges at the same
// offsets so all center support and ambiguity rules are shared.
const (
	contentShape   = 0
	contentPartner = 16
	contentRole    = 32
	contentKeys    = 16
	messagePair    = 3
	speakerPair    = 8
	contentTail    = bizRelation + 13 // replaces upload and RPC
	messageKeys    = 3 << (2 * messagePair)
)

// A verified speaker owns the typed text parts of its own message.
// Only the content view lifts this edge into a direct string pair.
// Keep the original scopes and transport model observations intact.
func (m *HTTPBusinessModel) observedValues(o *HTTPBusinessObservation) businessValues {
	v := o.values
	if m.content && o.typedParts {
		v[businessScalarValue] |= messageKeys
	}
	return v
}

// One bit per distinct shape in each role. Multiplicity, spelling,
// byte lengths and individual values do not survive the scan.
type businessShapes [contentKeys + int(HTTPRoleMetadata) + 1]uint16

// A role swap preserves the value histogram. Remember the ordered
// classes for each pair, independently in each enclosing object. The
// final mask records which of the two speakers owns each kind of text.
type businessPairs [speakerPair + 1]uint16

// The low byte captures the kinds of text owned by each speaker. Learn
// the speaker set separately in the high byte. Without this second
// check, a missing or ambiguous role could only make a mismatch vanish.
// A dangling role or text in another scope is a different configuration.
func (o *HTTPBusinessObservation) observedPairs() businessPairs {
	p := o.ordered
	if p[messagePair] == 0 {
		return p
	}
	var state uint
	if p[speakerPair]&15 != 0 {
		state |= 1
	}
	if p[speakerPair]&240 != 0 {
		state |= 2
	}
	if o.unpaired&messageKeys != 0 {
		state |= 4
	}
	p[speakerPair] |= 1 << (8 + state)
	return p
}

// A frequent speaker set need not have a frequent text kind. Check its
// supporting coordinates independently of the ordered kind mask.
func (c *businessCenter) supportedSpeakers(mask uint16) bool {
	state := mask >> 8
	var present uint16
	for j, v := range c.vector[bizMorph:bizUnpaired] {
		if v > 0 {
			present |= 1 << j
		}
	}
	return mask&255&^present == 0 &&
		(state&0xaa == 0 || present&15 != 0) &&
		(state&0xcc == 0 || present&240 != 0) &&
		(state&0xf0 == 0 || c.vector[bizUnpaired+2*messagePair] > 0 || c.vector[bizUnpaired+2*messagePair+1] > 0)
}

const (
	shapeOpaque uint16 = 1 << iota
	shapeEmpty
	shapeNumber
	shapeWord
	shapeMarkup
	shapeStructured
	shapeAddress
	shapeMailbox
	shapeTime
	shapeLines
	shapePhrase
	shapeUnicode
	shapePath
	shapeAlphanumeric
	shapeIdentifier
	shapeOther
)

func contentKinds(x uint16) uint16 {
	const (
		quantity  = shapeNumber | shapeTime
		prose     = shapePhrase | shapeLines
		composite = shapeMarkup | shapeStructured | shapeAddress | shapePath
	)
	var kinds uint16
	if x&^(quantity|prose|composite) != 0 {
		kinds |= 1
	}
	if x&quantity != 0 {
		kinds |= 2
	}
	if x&prose != 0 {
		kinds |= 4
	}
	if x&composite != 0 {
		kinds |= 8
	}
	return kinds
}

func (o *HTTPBusinessObservation) bindShapes(pair int, left, right uint16) {
	o.partners |= right
	a, b := contentKinds(left), contentKinds(right)
	if a&(a-1) != 0 && b&(b-1) != 0 {
		// With alternatives on both sides a Cartesian product would
		// invent bindings. Only the content model needs this distinction.
		o.mixedPair = true
		return
	}
	for ; a != 0; a &= a - 1 {
		o.ordered[pair] |= b << (4 * bits.TrailingZeros16(a))
	}
}

func (x *businessPairs) learn(groups []businessPairs, assign []uint8, mode, minGroups int) {
	var counts [len(businessPairs{})][16]int
	for i, g := range groups {
		if int(assign[i]) != mode {
			continue
		}
		for pair, mask := range g {
			for ; mask != 0; mask &= mask - 1 {
				j := bits.TrailingZeros16(mask)
				counts[pair][j]++
				if counts[pair][j] >= minGroups {
					x[pair] |= 1 << j
				}
			}
		}
	}
}

func (x businessPairs) mismatch(observed businessPairs) HTTPBusinessSignals {
	var extra HTTPBusinessSignals
	for pair, mask := range observed {
		if mask&^x[pair] != 0 {
			if pair == speakerPair {
				pair = messagePair
			}
			extra |= 1 << pair
		}
	}
	return extra
}

// Summarize the admitted field, including inexpensive scalar projections.
// Carrier escaping contributes no feature when a single URL layer can
// be accounted for. Never decode a second time or revisit the field.
func businessShape(f httpParamRef, role HTTPParamRole, m *httpFieldMeta, v *PVec2x, st *ragel.StreamStats) uint16 {
	switch {
	case role == HTTPRoleToken || role == HTTPRoleCredential || role == HTTPRoleFile || m.fileContent || m.filename:
		return shapeOpaque
	case len(f.value) == 0:
		return shapeEmpty
	case st == nil:
		if v[DimNumericPurity] >= .9 || m.businessScalar >= '0' && m.businessScalar <= '9' || m.businessScalar == '-' || m.businessScalar == '.' {
			return shapeNumber
		}
		if v[DimNaturalTextLike] >= .5 {
			return shapePhrase
		}
		return shapeWord
	}
	mask, n, d, a, spaces, hi, slash := &st.RawByteMask, st.BytesTotal, st.Digits, st.Alphas, st.Spaces, st.HighBytes, st.Slashes
	if st.HasDecoded && m.layers == 1 && m.invalidEscapes == 0 && st.NormValidUTF8 && (f.loc == LocQuery || m.container == httpForm || f.loc == LocCookie || m.container == httpJSON) {
		mask, n, d, a, spaces, hi, slash = &st.NormByteMask, st.NormLen, st.NormDigits, st.NormAlphas, st.NormSpaces, st.NormHighBytes, st.NormSlashes
	}
	has := func(c byte) bool { return mask[c>>6]&(uint64(1)<<(c&63)) != 0 }
	switch {
	case has('<') && has('>'):
		return shapeMarkup
	case has('{') && has('}') || has('[') && has(']'):
		return shapeStructured
	case slash > 0 && (has(':') || has('?')):
		return shapeAddress
	case has('@') && has('.') && spaces == 0:
		return shapeMailbox
	case d >= 4 && has('-') && has(':'):
		return shapeTime
	case has('\n') || has('\r'):
		return shapeLines
	case spaces > 0:
		return shapePhrase
	case hi > 0:
		// A change of writing system does not change a word into a
		// new content type. Preserve standalone non-text bytes.
		if st.ValidUTF8 && (st.NormLetterBytes > 0 || st.HighBytes > 0 && !st.HasDecoded) {
			return shapeWord
		}
		return shapeUnicode
	case d > 0 && (d == n || a == 0 && d+2 >= n && (has('.') || has('-') || has('+'))):
		return shapeNumber
	case a == n:
		return shapeWord
	case slash > 0:
		return shapePath
	case d+a == n:
		return shapeAlphanumeric
	case has('.') || has('_') || has('-'):
		return shapeIdentifier
	}
	return shapeOther
}

func (o *HTTPBusinessObservation) projectContent(dst *businessVector) *businessVector {
	*dst = businessVector{}
	present := false
	for key, mask := range o.shapes {
		if mask == 0 {
			continue
		}
		present = true
		switch {
		case key < contentKeys:
			dst[bizKey+key] = 1
		case key < contentKeys+bizRelation-contentRole:
			dst[contentRole+key-contentKeys] = 1
		default:
			dst[contentTail+key-contentKeys-(bizRelation-contentRole)] = 1
		}
		for ; mask != 0; mask &= mask - 1 {
			dst[contentShape+bits.TrailingZeros16(mask)]++
		}
	}
	if !present {
		return nil
	}
	for mask := o.partners; mask != 0; mask &= mask - 1 {
		dst[contentPartner+bits.TrailingZeros16(mask)] = 1
	}
	// Conditions proved by the parser are carrier-independent. The RPC
	// envelope, upload format and document morphology are already reflected
	// in field roles and must not become new semantic edges.
	signals := o.signals &^ (HTTPBusinessRPC | HTTPBusinessUpload | HTTPBusinessDocument)
	if o.typedParts {
		signals |= HTTPBusinessMessage
	}
	for mask := o.ordered[speakerPair]; mask != 0; mask &= mask - 1 {
		dst[bizMorph+bits.TrailingZeros16(mask)] = 1
	}
	for mask := uint32(signals); mask != 0; mask &= mask - 1 {
		dst[bizRelation+bits.TrailingZeros32(mask)] = 1
	}
	for mask := o.unpaired; mask != 0; mask &= mask - 1 {
		dst[bizUnpaired+bits.TrailingZeros16(mask)] = 1
	}
	for i := bizTyped; i < bizSize; i++ {
		if o.vector[i] > 0 {
			dst[i] = 1
		}
	}
	scaleBusiness(dst[:], 1)
	return dst
}
