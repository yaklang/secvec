package secvec

import "github.com/yaklang/secvec/morpheme"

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
	if r.Len() != 6 || r.Terminated() || len(r.Line(4)) != 0 || !recordRequestLine(w, r.Line(0)) {
		return false
	}
	body := r.Line(5)
	if len(body) == 0 {
		return false
	}
	var host, length, media bool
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
			if media || !recordMedia(w, a[4:]) {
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
	all, edges, words, ok := w.CompleteSymbolicField()
	return ok && len(all) >= len(body) && verifyRecordAtoms(w, body, edges[len(all)-len(body):], words, nil, true)
}

func recordDecimal(t morpheme.Atom) bool {
	const flags = morpheme.AtomFlagFiniteExact | morpheme.AtomFlagLeadingZero | morpheme.AtomFlagSignedNeg | morpheme.AtomFlagSignedPos | morpheme.AtomFlagNumericOverflow
	return t.Kind == morpheme.AtomInteger && t.Flags&flags == morpheme.AtomFlagFiniteExact
}

func recordRequestLine(w *morpheme.Workspace, a []morpheme.Atom) bool {
	n := len(a)
	if n < 6 || n%2 != 0 || !w.IdentifierIs(a[0], "POST") || a[0].ViewEnd+1 != a[1].ViewStart ||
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
