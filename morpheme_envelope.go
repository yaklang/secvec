package secvec

import "github.com/yaklang/secvec/morpheme"

// A short text record can contain required line delimiters. Discharge
// only a lone split-header coordinate when the separators have unique
// owners in one complete declared view and a benign projection agrees.
// No field value is reparsed as a protocol message.
func textRecordRole(w *morpheme.Workspace) int {
	r, ok := w.CompleteLineRecord()
	if !ok {
		return 0
	}
	if plainPart(w, &r) {
		return 1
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
