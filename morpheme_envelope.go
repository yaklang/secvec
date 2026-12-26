package secvec

import "github.com/yaklang/minirehs/morpheme"

// Offsets in the local settings projection, independent of PVec.
const (
	recordTextPart    = 3
	recordTextMessage = 4
)

// A short text record can contain required line delimiters. Discharge
// only a lone split-header coordinate when the separators have unique
// owners in one complete declared view and a benign projection agrees.
// Only retained terms are used. Zero denotes an unverified record.
func textRecordRole(w *morpheme.Workspace) int {
	r, ok := w.CompleteLineRecord()
	if !ok {
		return 0
	}
	if plainPart(w, &r) {
		return recordTextPart
	}
	if plainRecordMessage(w, &r) {
		return recordTextMessage
	}
	return 0
}

// A paired marker encloses a single named text part. A file, extension
// attribute, second part, suffix, or another header is outside this form.
func plainPart(w *morpheme.Workspace, r *morpheme.LineRecord) bool {
	if r.Len() != 5 || len(r.Line(2)) != 0 || len(r.Strings()) != 1 {
		return false
	}
	left, h, body, right := r.Line(0), r.Line(1), r.Line(3), r.Line(4)
	n := len(left)
	if n < 2 || len(right) != n+1 || !doubleDash(right[n]) || left[n-1].Flags&morpheme.AtomFlagAlphaNumeric == 0 ||
		!w.SameIdentifier(left[n-1], right[n-1]) || !compactTerms(left) || !compactTerms(right) {
		return false
	}
	for i := 0; i < n-1; i++ {
		if !doubleDash(left[i]) || !doubleDash(right[i]) {
			return false
		}
	}
	if len(h) != 11 || !compoundName(w, h, "content", "disposition") || h[3].Kind != morpheme.AtomColon ||
		h[3].ViewStart != h[2].ViewEnd || h[4].ViewStart != h[3].ViewEnd+1 ||
		!compoundName(w, h[4:], "form", "data") || h[7].Op != morpheme.OpSemi || h[6].ViewEnd != h[7].ViewStart ||
		h[8].ViewStart != h[7].ViewEnd+1 || !w.IdentifierIsFold(h[8], "name") || h[9].Op != morpheme.OpEq || h[9].ViewEnd != h[9].ViewStart+1 ||
		h[10].Kind != morpheme.AtomStringLiteralCandidate || h[10].Roles&morpheme.RoleQuoteDouble == 0 || !compactTerms(h[8:]) {
		return false
	}
	name := &r.Strings()[0]
	if !name.IsName() || name.RawStart != h[10].RawStart || name.RawEnd != h[10].RawEnd {
		return false
	}
	if len(body) == 0 {
		return false
	}
	for i, t := range body {
		if !t.IsIdentifierLike() || t.Flags&morpheme.AtomFlagAlphaNumeric == 0 || t.Roles&morpheme.RoleVarSigil != 0 ||
			i > 0 && t.ViewStart != body[i-1].ViewEnd+1 {
			return false
		}
	}
	return true
}

func doubleDash(t morpheme.Atom) bool {
	const pair = morpheme.RolePrefixOp | morpheme.RoleSuffixOp
	return t.Kind == morpheme.AtomCommentBoundary && t.Roles&pair == pair && t.ViewEnd == t.ViewStart+2
}

func compactTerms(a []morpheme.Atom) bool {
	for i := 1; i < len(a); i++ {
		if a[i-1].ViewEnd != a[i].ViewStart {
			return false
		}
	}
	return true
}

func compoundName(w *morpheme.Workspace, a []morpheme.Atom, x, y string) bool {
	return len(a) >= 3 && w.IdentifierIsFold(a[0], x) && a[1].Op == morpheme.OpSub && w.IdentifierIsFold(a[2], y) && compactTerms(a[:3])
}

// Length-delimited text must begin and end at field boundaries. Require
// the start line, a single authority, media type, a single length and a
// compact scalar body. No second message or implicit body is consumed.
func plainRecordMessage(w *morpheme.Workspace, r *morpheme.LineRecord) bool {
	if r.Len() != 6 || r.Terminated() || len(r.Line(4)) != 0 || !recordRequestLine(w, r) {
		return false
	}
	body := r.Line(5)
	if len(body) == 0 {
		return false
	}
	var host, length, media, form bool
	for i := 1; i < 4; i++ {
		a := r.Line(i)
		if len(a) < 3 {
			return false
		}
		if w.IdentifierIsFold(a[0], "host") {
			if host || a[1].Kind != morpheme.AtomColon || a[0].ViewEnd != a[1].ViewStart || a[1].ViewEnd+1 != a[2].ViewStart ||
				!compactTerms(a[2:]) || len(a)%2 != 1 {
				return false
			}
			for j, t := range a[2:] {
				if j%2 == 0 && (!t.IsIdentifierLike() || t.Flags&morpheme.AtomFlagAlphaNumeric == 0) || j%2 != 0 && t.Op != morpheme.OpDot {
					return false
				}
			}
			host = true
			continue
		}
		if len(a) < 5 || a[3].Kind != morpheme.AtomColon || a[2].ViewEnd != a[3].ViewStart || a[3].ViewEnd+1 != a[4].ViewStart {
			return false
		}
		switch {
		case compoundName(w, a, "content", "length"):
			if length || len(a) != 5 || !recordDecimal(a[4]) || a[4].IntVal != int64(body[len(body)-1].ViewEnd-body[0].ViewStart) {
				return false
			}
			length = true
		case compoundName(w, a, "content", "type"):
			if media {
				return false
			}
			form = formRecordMedia(w, a[4:])
			if !form && !recordMedia(w, a[4:]) {
				return false
			}
			media = true
		default:
			return false
		}
	}
	if !host || !length || !media {
		return false
	}
	if form {
		return len(r.Strings()) == 0 && recordFormFields(body)
	}
	all, edges, words, ok := w.CompleteSymbolicField()
	return ok && len(all) >= len(body) && verifyRecordAtoms(w, body, edges[len(all)-len(body):], words, nil, true)
}

func recordDecimal(t morpheme.Atom) bool {
	const flags = morpheme.AtomFlagFiniteExact | morpheme.AtomFlagLeadingZero | morpheme.AtomFlagSignedNeg | morpheme.AtomFlagSignedPos | morpheme.AtomFlagNumericOverflow
	return t.Kind == morpheme.AtomInteger && t.Flags&flags == morpheme.AtomFlagFiniteExact
}

func recordRequestLine(w *morpheme.Workspace, r *morpheme.LineRecord) bool {
	a := r.Line(0)
	n := len(a)
	if n < 6 || n%2 != 0 || !r.OpeningIs("POST") || a[0].ViewEnd+1 != a[1].ViewStart ||
		!w.IdentifierIs(a[n-3], "HTTP") || a[n-4].ViewEnd+1 != a[n-3].ViewStart || a[n-2].Op != morpheme.OpDiv ||
		!compactTerms(a[1:n-3]) || !compactTerms(a[n-3:]) {
		return false
	}
	v := a[n-1]
	if v.Kind != morpheme.AtomDecimal || v.ViewEnd-v.ViewStart != 3 || v.FloatVal() != 1.1 {
		return false
	}
	for i := 1; i < n-3; i += 2 {
		if a[i].Op != morpheme.OpDiv || !a[i+1].IsIdentifierLike() || a[i+1].Flags&morpheme.AtomFlagAlphaNumeric == 0 {
			return false
		}
	}
	return true
}

func recordMedia(w *morpheme.Workspace, a []morpheme.Atom) bool {
	if len(a) < 3 || !w.IdentifierIsFold(a[0], "application") || a[1].Op != morpheme.OpDiv || !w.IdentifierIsFold(a[2], "json") || !compactTerms(a[:3]) {
		return false
	}
	if len(a) == 3 {
		return true
	}
	if len(a) != 9 || a[2].ViewEnd != a[3].ViewStart || a[3].Op != morpheme.OpSemi || a[3].ViewEnd+1 != a[4].ViewStart || !compactTerms(a[4:]) {
		return false
	}
	return w.IdentifierIsFold(a[4], "charset") && a[5].Op == morpheme.OpEq && a[5].ViewEnd == a[5].ViewStart+1 && w.IdentifierIsFold(a[6], "utf") && a[7].Op == morpheme.OpSub && recordDecimal(a[8]) && a[8].IntVal == 8
}

func formRecordMedia(w *morpheme.Workspace, a []morpheme.Atom) bool {
	return len(a) == 9 && compactTerms(a) && w.IdentifierIsFold(a[0], "application") &&
		a[1].Op == morpheme.OpDiv && compoundName(w, a[2:], "x", "www") &&
		a[5].Op == morpheme.OpSub && compoundName(w, a[6:], "form", "urlencoded")
}

// Only a flat, unescaped list of unique scalar pairs can account
// for a form body. Never reinterpret a value as another parameter.
func recordFormFields(a []morpheme.Atom) bool {
	if len(a)%4 != 3 || !compactTerms(a) {
		return false
	}
	for i := 0; i < len(a); i += 4 {
		key, eq, val := a[i], a[i+1], a[i+2]
		if i > 0 && (a[i-1].Op != morpheme.OpBitAnd || a[i-1].ViewEnd-a[i-1].ViewStart != 1) ||
			!key.IsIdentifierLike() || key.Flags&morpheme.AtomFlagAlphaNumeric == 0 || key.ByteLen > morpheme.MaxVerifySpanBytes ||
			eq.Op != morpheme.OpEq || eq.ViewEnd-eq.ViewStart != 1 ||
			!recordDecimal(val) && (!val.IsIdentifierLike() || val.Flags&morpheme.AtomFlagAlphaNumeric == 0) {
			return false
		}
		// A collision only vetoes the proof. A case variant must not
		// become a second independent key in a folding consumer.
		for j := 0; j < i; j += 4 {
			if a[j].FoldHash == key.FoldHash {
				return false
			}
		}
	}
	return true
}

// recordHeaderVote is for standalone text only. The evidence must
// include exactly one paired delimiter through the colon of a mandatory
// header. It cannot explain a value, a different line or an encoded view.
func recordHeaderVote(w *morpheme.Workspace, ev *PayloadMatch) bool {
	if !ev.Localized || ev.Decoded || w.DerivedChanged() {
		return false
	}
	r, ok := w.CompleteLineRecord()
	if !ok || !plainRecordMessage(w, &r) {
		return false
	}
	for i := 1; i <= 3; i++ {
		line := r.Line(i)
		colon := 1
		if line[colon].Kind != morpheme.AtomColon {
			colon = 3
		}
		if int(line[0].RawStart)-2 != ev.ByteStart || int(line[colon].RawEnd) != ev.ByteEnd {
			continue
		}
		var x [islandDims]float32
		mv := w.ProjectContentVector()
		projectCore(x[:], &mv)
		x[coreSemanticDims+recordTextMessage] = 1
		return benignSettingsVote(&x)
	}
	return false
}

// messageTarget requires an entire first line, including a bounded
// origin-form target and HTTP/1.1. The outer request is never consulted.
func messageTarget(r *morpheme.LineRecord) []morpheme.Atom {
	a := r.Line(0)
	n := len(a)
	if n < 5 || !(r.OpeningIs("POST") || r.OpeningIs("PUT") || r.OpeningIs("PATCH") || r.OpeningIs("GET") || r.OpeningIs("DELETE")) ||
		a[0].ViewEnd+1 != a[1].ViewStart || a[1].Op != morpheme.OpDiv || !compactTerms(a[1:n-3]) ||
		a[n-4].ViewEnd+1 != a[n-3].ViewStart || !r.SectionWord(0, n-3, "http") || a[n-2].Op != morpheme.OpDiv || !compactTerms(a[n-3:]) {
		return nil
	}
	v := a[n-1]
	if v.Kind != morpheme.AtomDecimal || v.ViewEnd-v.ViewStart != 3 || v.FloatVal() != 1.1 {
		return nil
	}
	return a[1 : n-3]
}

func messageStart(r *morpheme.LineRecord) bool {
	return messagePath(messageTarget(r))
}

func messagePath(path []morpheme.Atom) bool {
	if len(path) == 0 {
		return false
	}
	for _, t := range path {
		if !t.IsIdentifierLike() && !recordDecimal(t) && t.Op != morpheme.OpDot && t.Op != morpheme.OpSub && t.Op != morpheme.OpDiv {
			return false
		}
	}
	return true
}

func messageAuthority(v []morpheme.Atom) bool {
	if len(v) == 0 || !compactTerms(v) {
		return false
	}
	if n := len(v); n >= 3 && v[n-2].Kind == morpheme.AtomColon {
		if !recordDecimal(v[n-1]) || v[n-1].IntVal < 1 || v[n-1].IntVal > 65535 {
			return false
		}
		v = v[:n-2]
	}
	if len(v) == 1 && v[0].Flags&morpheme.AtomFlagOctetTuple != 0 {
		return true
	}
	if len(v)%2 == 0 {
		return false
	}
	for i, t := range v {
		if i%2 == 0 {
			if !(t.IsIdentifierLike() && t.Flags&morpheme.AtomFlagAlphaNumeric != 0 || recordDecimal(t)) {
				return false
			}
		} else if t.Op != morpheme.OpDot && t.Op != morpheme.OpSub {
			return false
		}
	}
	return true
}

func messageMember(a []morpheme.Atom) (int, []morpheme.Atom) {
	if len(a) < 3 || !a[0].IsIdentifierLike() {
		return 0, nil
	}
	colon := 1
	for colon+1 < len(a) && a[colon].Op == morpheme.OpSub && a[colon+1].IsIdentifierLike() {
		colon += 2
	}
	if colon+1 >= len(a) || a[colon].Kind != morpheme.AtomColon || !compactTerms(a[:colon+1]) || a[colon].ViewEnd+1 != a[colon+1].ViewStart {
		return 0, nil
	}
	return colon, a[colon+1:]
}

// The first section must bind its own authority and length. A negative
// count, unequal repeated counts or two different framing mechanisms
// give a contextual finding. A body resembling a second message never
// supplies a missing header or changes the outer transport decision.
func messageConflict(w *morpheme.Workspace) islandDecision {
	r, ok := w.InitialLineSection()
	if !ok || r.Len() < 4 || r.TailBytes() == 0 || !messageStart(&r) {
		return islandDecision{}
	}
	var host, length, transfer, conflict bool
	var size int64
	var first, last uint32
	for i := 1; i < r.Len()-1; i++ {
		a := r.Line(i)
		colon, v := messageMember(a)
		if v == nil {
			return islandDecision{}
		}
		switch {
		case colon == 1 && r.SectionWord(i, 0, "host"):
			if host || !messageAuthority(v) {
				return islandDecision{}
			}
			host = true
			continue
		case colon == 3 && r.SectionWord(i, 0, "content") && r.SectionWord(i, 2, "length"):
			if len(v) != 1 {
				return islandDecision{}
			}
			t := v[0]
			if t.Kind == morpheme.AtomSignedNumberCandidate && t.Flags&(morpheme.AtomFlagSignedNeg|morpheme.AtomFlagFiniteExact) == morpheme.AtomFlagSignedNeg|morpheme.AtomFlagFiniteExact && t.IntVal < 0 {
				conflict = true
			} else if !recordDecimal(t) {
				return islandDecision{}
			}
			conflict = conflict || length && size != t.IntVal
			length, size = true, t.IntVal
		case colon == 3 && r.SectionWord(i, 0, "transfer") && r.SectionWord(i, 2, "encoding"):
			if len(v) != 1 || !r.SectionWord(i, colon+1, "chunked") {
				return islandDecision{}
			}
			transfer = true
		default:
			continue
		}
		if first == 0 {
			first = a[0].RawStart
		}
		last = v[len(v)-1].RawEnd
	}
	if !host || !length || !(conflict || transfer) {
		return islandDecision{}
	}
	return islandDecision{family: ClassHTTPSmuggling, start: first, end: last, decoded: w.DeclaredTransportOnly(), recover: true, contextual: true}
}

// requestOperand binds a reduced operand to the only parameter in an
// intact request target. An example embedded in prose, another header,
// another value or a trailing body cannot complete this production.
func requestOperand(w *morpheme.Workspace) (morpheme.EscapedOperand, bool) {
	r, v, ok := w.EscapedSection()
	if !ok || r.TailBytes() != 0 || r.Len() < 3 {
		return morpheme.EscapedOperand{}, false
	}
	host, length := false, false
	for j := 1; j < r.Len()-1; j++ {
		colon, terms := messageMember(r.Line(j))
		switch {
		case terms == nil:
			return morpheme.EscapedOperand{}, false
		case colon == 1 && r.SectionWord(j, 0, "host"):
			if host || !messageAuthority(terms) {
				return morpheme.EscapedOperand{}, false
			}
			host = true
		case colon == 3 && r.SectionWord(j, 0, "content") && r.SectionWord(j, 2, "length"):
			if length || len(terms) != 1 || !recordDecimal(terms[0]) || terms[0].IntVal != 0 {
				return morpheme.EscapedOperand{}, false
			}
			length = true
		case colon == 3 && r.SectionWord(j, 0, "transfer") && r.SectionWord(j, 2, "encoding"):
			return morpheme.EscapedOperand{}, false
		}
	}
	if !host {
		return morpheme.EscapedOperand{}, false
	}
	t := messageTarget(&r)
	if len(t) < 5 || t[len(t)-1].RawEnd != v.RawEnd {
		return morpheme.EscapedOperand{}, false
	}
	for i, a := range t {
		if a.Kind == morpheme.AtomSeparator && a.Roles&morpheme.RoleWildcard != 0 {
			if i+3 >= len(t) || !messagePath(t[:i]) || !t[i+1].IsIdentifierLike() || t[i+1].Roles&morpheme.RoleVarSigil != 0 ||
				t[i+2].Op != morpheme.OpEq || t[i+2].ViewEnd-t[i+2].ViewStart != 1 ||
				t[i+2].RawEnd != v.RawStart || t[i+3].RawStart != v.RawStart {
				return morpheme.EscapedOperand{}, false
			}
			return v, true
		}
	}
	return morpheme.EscapedOperand{}, false
}

// Last fallback only. No recursive field survey. The local parser sees
// only a strictly smaller value provisionally decoded during the stream.
// Even a corroborated relation has no authority over an outer request.
func (trace *familyTrace) requestRelation(w *morpheme.Workspace) islandDecision {
	v, ok := w.EscapedFormValue()
	if !ok {
		v, ok = requestOperand(w)
	}
	if !ok {
		return islandDecision{}
	}
	var reduced [morpheme.MaxTransferToken]byte
	n := copy(reduced[:], v.Bytes)
	cfg := morpheme.DefaultConfig()
	cfg.Mode = morpheme.ModeQuery
	cfg.DeclaredOnly = true
	cfg.EnableDerivedView = v.Nested
	w.Scan(reduced[:n], cfg)
	// A complete request can supply one declared, reduced query
	// operand. The outer coordinates and the separator transform
	// must both belong to that value. Never use a second hypothesis.
	if !v.Nested && v.SeparatorTransform&morpheme.TransformUnicodeCompat != 0 {
		if d := relativeDecision(w, v.SeparatorTransform); d.recover {
			d.start, d.end = v.RawStart, v.RawEnd
			return d
		}
	}
	if v.Nested && !w.DerivedChanged() {
		return islandDecision{}
	}
	a, _, _, ok := w.CompleteSymbolicField()
	if !ok {
		return islandDecision{}
	}
	if seen, balanced := w.DocumentFences(); seen || !balanced {
		return islandDecision{}
	}
	d := trace.transferRelation(w, a, v.RawEnd)
	if d.recover {
		d.start = v.RawStart
	}
	return d
}
