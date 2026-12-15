//go:build minirehs_regions

package secvec

import "github.com/yaklang/minirehs/ragel"

// Only compare an already-delimited short token with a contiguous,
// unchanged source spelling. An edit elsewhere in the field is fine.
func sourceWord(raw string, f *ragel.FieldSyntax, start, end uint32) string {
	if start >= end || end-start > 16 {
		return ""
	}
	n := end - start
	if f != nil {
		var ok bool
		start, end, ok = f.RawRange(start, end)
		if !ok || end-start != n {
			return ""
		}
	}
	if uint64(end) > uint64(len(raw)) {
		return ""
	}
	return raw[start:end]
}

// An external binding belongs to a particular CSS declaration. A URL
// in a neighboring background, a string or a comment cannot supply it.
func externalStyleBinding(s *ragel.SyntaxSummary, resources *ragel.ResourceRelationSet, f *ragel.FieldSyntax, raw string) bool {
	if resources == nil || s.Status.Incomplete() || s.Markup.Recoveries != 0 || s.CSS.Status != ragel.SyntaxComplete ||
		s.CSS.Recoveries != 0 || s.CSS.Escapes != 0 || s.CSS.Declarations == 0 || resources.Count > ragel.MaxResourceSpans {
		return false
	}
	for _, r := range resources.Spans[:resources.Count] {
		if r.Use != ragel.ResourceCSSURL || (r.Site != ragel.ResourceStyleBody && r.Site != ragel.ResourceInlineCSS) ||
			r.Kind != ragel.ResourceHTTP || !r.Authority || r.Ambiguous || r.Recovered || r.PropertyTo > r.NameFrom || r.CallTo <= r.To || r.CallTo > s.Processed {
			continue
		}
		name := sourceWord(raw, f, r.PropertyFrom, r.PropertyTo)
		if httpEqualFold([]byte(name), "-moz-binding") || httpEqualFold([]byte(name), "behavior") && r.To >= 4 && httpEqualFold([]byte(sourceWord(raw, f, r.To-4, r.To)), ".htc") {
			return true
		}
	}
	return false
}

// On this dedicated track there is no direct invocation. Retain two
// short identifier intervals in the otherwise unused call registers.
func reduceElementLookup(reg *ragel.TokenRegisters, t ragel.SyntaxToken) {
	(*argumentState)(reg).elementToken(t, argumentClass(t))
}

func (a *argumentState) elementToken(t ragel.SyntaxToken, c byte) {
	if t.ASCIIWord() {
		pos := uint64(t.Start())<<32 | uint64(t.End())
		switch a[argCount] {
		case 0:
			a[argFirstCall] = pos
		case 13:
			a[argSecondCall] = pos
		}
	}
	a.accept(t, c)
}

// Bind one element's text to the key of an immediately following
// computed invocation. Markup must independently close the same tag.
// Compare variable spellings case-sensitively, not by folded token ID.
func (a *argumentState) elementLookup(s *ragel.SyntaxSummary, f *ragel.FieldSyntax, raw string) bool {
	m := &s.Markup
	if s.Status.Incomplete() || m.Status != ragel.SyntaxComplete || m.Elements != 1 || m.Opened != 1 || m.Closed != 1 || m.Attributes != 0 || m.Recoveries != 0 ||
		a[argEnd] != s.Bytes || a[argCount] != 18 && !(a[argCount] == 19 && a.tail(0) == ';') {
		return false
	}
	if a.at(1) != '=' || a.at(2) != '<' || !argumentName(a.at(3)) || a.at(4) != '>' || a.at(5) != argDialog ||
		a.at(6) != '<' || a.at(7) != '/' || a.at(8) != a.at(3) || a.at(9) != '>' || a.at(10) != ';' ||
		!argumentName(a.at(11)) || a.at(12) != '[' || a.at(14) != ']' || a.at(15) != '(' || a.roleAt(16) != argNumber || a.roleAt(17) != ')' {
		return false
	}
	left, right := a[argFirstCall], a[argSecondCall]
	name := sourceWord(raw, f, uint32(left>>32), uint32(left))
	return name != "" && name == sourceWord(raw, f, uint32(right>>32), uint32(right))
}
