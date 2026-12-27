package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
)

// Prefix selection and strict object validation have different contracts.
// The prefix consumer keeps the first spelling of each exact key, including
// non-string values, even when a later member is unfinished.
var tokenHeaderFields = fieldplan.CompileWireForms("alg", "kid", "jku", "x5u")

type tokenHeader struct {
	data   []byte
	fields [4]ragel.JSONSelectedField
}

func selectTokenHeader(data []byte) (h tokenHeader) {
	r := tokenHeaderFields.SelectJSONPrefix()
	r.Feed(data, true, h.fields[:])
	h.data = data
	return h
}

func (h *tokenHeader) value(i int, dst []byte) ([]byte, bool, bool) {
	f := h.fields[i]
	if !f.String {
		return nil, f.Present, f.Present
	}
	raw := h.data[f.Start:f.End]
	if !f.Escaped || len(raw) > len(dst) {
		return raw, true, false
	}
	out, _, _ := byteStringPlan.Decode(dst[:0:len(dst)], raw, nil)
	return out, true, false
}

const (
	headerFragment = iota
	payloadFragment
	signatureFragment
	algorithmFragment
	tokenLeader
)

var tokenSeries = func() *ragel.RunSeriesPlan {
	s := ragel.RunSeriesSpec{
		Parts: []ragel.RunPart{
			{Prefix: "eyJ", Min: 8, Max: 516},
			{Prefix: "eyJ", Min: 7, Max: 1028},
			{Max: 513},
		},
		Separator: '.', FrameStart: '{', FrameEnd: "}.eyj",
		Literals: []ragel.LiteralBit{
			{Bit: headerFragment, Text: "header={"}, {Bit: payloadFragment, Text: "payload={"}, {Bit: signatureFragment, Text: "signature="},
			{Bit: algorithmFragment, Text: "'alg':'none'"}, {Bit: algorithmFragment, Text: `"alg":"none"`},
			{Bit: tokenLeader, Text: "bearer "},
		},
	}
	for i := range s.Alphabet {
		s.Alphabet[i] = isB64URLByte(byte(i))
		s.Terminal[i] = isJWTBoundaryAfter(byte(i))
	}
	p, err := ragel.CompileRunSeries(s)
	if err != nil {
		panic(err)
	}
	return p
}()

var tokenRoleForms = fieldplan.CompileWireForms(`(?i:authorization|proxy-authorization|x-auth-token|access_token|id_token|refresh_token|token|jwt|auth_token)`)

var tokenPrivilege = fieldplan.CompileFieldLiterals([]ragel.LiteralBit{
	{Text: `"admin"`}, {Text: `"root"`}, {Text: `"superuser"`}, {Text: `"system"`}, {Text: `"role":"admin"`}, {Text: `"is_admin":true`},
})
var tokenKeyIndicators = fieldplan.CompileFieldLiterals([]ragel.LiteralBit{
	{Text: "../"}, {Text: "..\\"}, {Text: "/dev/null"}, {Text: "/proc/"}, {Text: "/etc/"},
	{Text: "' union "}, {Text: "\" union "}, {Text: "|"}, {Text: ";"},
})

func hasPrivilegedClaimsSlice(claims []byte) bool {
	m, _ := tokenPrivilege.Matches(claims)
	return m != 0
}

func hasKidInjectionToken(kid []byte) bool {
	m, _ := tokenKeyIndicators.Matches(kid)
	return m != 0
}

type tokenEvidence uint8

const (
	tokenKey tokenEvidence = iota + 1
	tokenReference
	tokenUnsigned
	tokenEmpty
	tokenDecomposed
)

// First evidence in wire order for each role. An unsigned observation
// alone only qualifies in a credential field. A different role can still
// require a later record. No string, key, or decoded value is retained.
type tokenObservations struct {
	role, general                               tokenEvidence
	ready, altered, firstKnown, firstPrivileged bool
	first, second                               int
}

func (o *tokenObservations) add(t tokenEvidence, general bool) {
	if o.role == 0 {
		o.role = t
	}
	if general && o.general == 0 {
		o.general = t
	}
}

func (o tokenObservations) proof(name []byte) scalarProof {
	kind := o.general
	if o.role != o.general && (len(name) == 0 || tokenRoleForms.Classify(name) != 0) {
		kind = o.role
	}
	switch kind {
	case tokenKey:
		return scalarProof{ClassAuthTamper, "jwt_kid_header_injection"}
	case tokenReference:
		return scalarProof{ClassAuthTamper, "jwt_remote_key_url_injection"}
	case tokenUnsigned:
		return scalarProof{ClassAuthTamper, "jwt_alg_none_bypass"}
	case tokenEmpty:
		return scalarProof{ClassAuthTamper, "jwt_empty_signature"}
	case tokenDecomposed:
		return scalarProof{ClassAuthTamper, "jwt_unencoded_alg_none"}
	}
	return scalarProof{}
}

// Request both role projections at once. Decoding is bounded to the
// matching components and the independent claims view is evaluated only
// for algorithms whose policy actually consumes it.
func (o *tokenObservations) segment(b []byte, s ragel.RunSeries) {
	i, j := s.Part(0)
	c, k := s.Part(1)
	sig := s.End > s.Start[2]
	var hBuf [512]byte
	hRaw := decodeB64URLLenient(b[i:j], hBuf[:])
	if len(hRaw) < 8 || hRaw[0] != '{' {
		return
	}
	h := selectTokenHeader(hRaw)
	var uAlg, uKid, uJku, uX5u [256]byte
	alg, _, badAlg := h.value(0, uAlg[:])
	if badAlg {
		return
	}
	algTrim := trimScalar(alg)
	none := eqFoldASCII(algTrim, "none")
	var claims []byte
	var buf [1024]byte
	if none || !sig && isJWSSigningAlgName(algTrim) {
		claims = decodeB64URLLenient(b[c:k], buf[:])
		if i == 0 && j >= 8 && k-c <= 1024 {
			o.firstKnown = true
			o.firstPrivileged = hasPrivilegedClaimsSlice(claims)
		}
	}
	privileged := false
	if i == 0 && o.firstKnown {
		privileged = o.firstPrivileged
	} else if len(claims) > 0 {
		privileged = hasPrivilegedClaimsSlice(claims)
	}
	future := none && hasFarFutureJWTExp(claims)
	// Canonical spelling uses the original, smaller unescape budget.
	// Values wider than that budget are compared on the wire spelling.
	small := alg
	if f := h.fields[0]; f.Escaped && f.End-f.Start > 64 {
		small = hRaw[f.Start:f.End]
	}
	if eqFoldASCII(trimScalar(small), "none") && (string(small) != "none" || sig || future) {
		o.altered = true
	}
	kid, _, badKid := h.value(1, uKid[:])
	jku, _, badJku := h.value(2, uJku[:])
	x5u, _, badX5u := h.value(3, uX5u[:])
	if badKid || badJku || badX5u {
		return
	}
	switch {
	case len(kid) > 0 && hasKidInjectionToken(kid):
		o.add(tokenKey, true)
	case sliceHasPrefixASCII(jku, "http://") || sliceHasPrefixASCII(x5u, "http://"):
		o.add(tokenReference, true)
	case none:
		o.add(tokenUnsigned, string(alg) != "none" || sig || s.Before&(1<<tokenLeader) != 0 || future || privileged)
	case !sig && isJWSSigningAlgName(algTrim) && privileged:
		o.add(tokenEmpty, true)
	}
}

func readTokenObservations(b []byte) (out tokenObservations) {
	out.ready = true
	f := tokenSeries.Scan(b, func(s ragel.RunSeries) bool {
		out.segment(b, s)
		return out.general == 0 || !out.altered
	})
	out.first, out.second = f.FirstSeparator, f.SecondSeparator
	if out.general != 0 {
		return out
	}
	if i := f.Marker; f.FirstEnd > 8 && f.FirstEnd <= 512 && i > 8 && i <= 512 && i+5 < len(b) && b[i+4] == 'J' && f.Frame >= 0 {
		header := selectTokenHeader(b[f.Frame : i+1])
		var key [256]byte
		if kid, _, bad := header.value(1, key[:]); !bad && len(kid) > 0 && hasKidInjectionToken(kid) {
			out.add(tokenKey, true)
			return out
		}
	}
	const fragments = 1<<headerFragment | 1<<payloadFragment | 1<<signatureFragment | 1<<algorithmFragment
	if f.Literals&fragments == fragments {
		out.add(tokenDecomposed, true)
	}
	return out
}

func (v *fieldProjections) tokenObservations(b []byte) tokenObservations {
	if v == nil || len(b) == 0 || len(v.fieldSource) != len(b) || &v.fieldSource[0] != &b[0] {
		return readTokenObservations(b)
	}
	if !v.tokens.ready {
		v.tokens = readTokenObservations(b)
	}
	return v.tokens
}

func jwtScalarTamperProof(data, fieldName []byte) scalarProof {
	return readTokenObservations(data).proof(fieldName)
}

func (o tokenObservations) reinforced(data []byte) bool {
	if o.altered || sliceHasPrefixASCII(trimScalar(data), "bearer ") {
		return true
	}
	if o.firstKnown {
		return o.firstPrivileged
	}
	return privilegedClaimSpan(data, o.first, o.second)
}

// Only rule out a compact, prefixed or decomposed record when a required
// symbol is missing on this complete wire spelling. Preserve the unmasked
// membership semantics of the other named record consumers.
func (v *fieldProjections) namedRecord(data []byte, sc *ragel.Scratch) assignmentInput {
	a := v.assignments(false)
	if sc != nil && sc.Stats.BytesTotal == len(data) {
		m := &sc.Stats.RawByteMask
		a.noLF = !maskHas(m, '\n')
		compact := maskHas(m, '.') && maskHas(m, 'J') && maskLetter(m, 'e') && maskLetter(m, 'y')
		a.noToken = !compact && !(jwtDecomposedHeader.possible(m) && jwtDecomposedSig.possible(m))
		if bits, known := sc.LiteralFacts(ragel.TrackRaw); known && bits&(1<<(factRecordBase+sfTokenLead)) == 0 {
			a.noToken = true
		}
	}
	return a
}
