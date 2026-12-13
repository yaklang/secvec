//go:build minirehs_regions

package secvec

import "github.com/yaklang/minirehs/ragel"

// A legacy style expression may be split by complete block comments.
// Keep its lexical explanation separate from the script grammar. Only
// that grammar can confirm a completed nested call at the same offsets.
const fragmentShift = 56

const (
	fragmentPart byte = iota << 4
	fragmentSlash
	fragmentComment
	fragmentStar
	fragmentResume
)

// The high nibble is the comment state and the low nibble is the
// matched length. An ordinary token boundary never joins two words.
func keywordPart(name string, state byte, t ragel.SyntaxToken, gap bool) (byte, bool) {
	c, _ := t.Symbol()
	n := state & 15
	mode := state & 240
	if mode == fragmentComment || mode == fragmentStar {
		if mode == fragmentStar && c == '/' && !gap {
			return n | fragmentResume, false
		}
		if c == '*' {
			return n | fragmentStar, false
		}
		return n | fragmentComment, false
	}
	if !gap && n != 0 {
		if c == '/' && (mode == fragmentPart || mode == fragmentResume) {
			return n | fragmentSlash, false
		}
		if mode == fragmentSlash && c == '*' {
			return n | fragmentComment, false
		}
		if mode == fragmentResume {
			end := int(n) + int(t.End()-t.Start())
			if end <= len(name) && t.EqualFold(name[n:end]) {
				if end == len(name) {
					return 0, true
				}
				return byte(end), false
			}
		}
	}
	if state != 0 {
		return 0, false
	}
	size := int(t.End() - t.Start())
	if size > 0 && size < len(name) && t.EqualFold(name[:size]) {
		return byte(size), false
	}
	return 0, false
}

func reduceScriptFragment(reg *ragel.TokenRegisters, t ragel.SyntaxToken) {
	a := (*argumentState)(reg)
	c := argumentClass(t)
	gap := uint64(t.Start()) != a[argEnd]
	part := byte(a[argFacts] >> fragmentShift)
	progress, joined := keywordPart("expression", part, t, gap)
	if part != 0 && progress == 0 && !joined {
		progress, _ = keywordPart("expression", 0, t, gap)
	}
	a[argFacts] = a[argFacts]&((1<<fragmentShift)-1) | uint64(progress)<<fragmentShift
	if joined {
		c = argDynamic
		a[argFacts] |= fragmentJoined
	} else if c == argDynamic {
		a[argFacts] &^= fragmentJoined
	}
	switch c {
	case ':':
		a[argFacts] |= fragmentColon
	case '=':
		a[argFacts] |= fragmentAssign
	}
	a.accept(t, c)
}

func (a *argumentState) scriptFragment(j *ragel.JavaScriptSyntax) bool {
	if j.Calls != 2 || j.NestedCalls != 1 || j.Recoveries != 0 || j.Status&ragel.SyntaxDepthLimit != 0 {
		return false
	}
	outer, inner := j.LastCall, j.ArgumentCall
	if inner.To+1 != outer.To || inner.From != outer.Open+1 || outer.To >= uint32(a[argEnd]) {
		return false
	}
	child := uint64(inner.From)<<32 | uint64(inner.Open)
	parent := uint64(outer.From)<<32 | uint64(outer.Open)
	if parent == a[argStyleCall] && child == a[argFirstCall] && j.Arguments == 2 {
		// Require an assignment inside a bracketed attribute, or both
		// a property delimiter and an actual comment split at a tag end.
		return a.at(0) == '[' && a.tail(0) == ']' && a[argFacts]&fragmentAssign != 0 ||
			a.tail(0) == '>' && a[argFacts]&(fragmentJoined|fragmentColon) == fragmentJoined|fragmentColon && j.Comments != 0
	}
	// A standalone numeric method call in a string constructor is
	// common in documentation. Require its enclosing dialog invocation,
	// a separate dangling quote and an immediately adjacent markup end.
	return parent == a[argFirstCall] && outer.From == 0 && a[argEnd]-uint64(outer.To) <= 8 &&
		a.at(0) == argDialog && a.at(2) == argString && a.at(3) == '.' &&
		argumentName(a.at(4)) && a.at(5) == '(' && a.at(6) == argNumber && a.at(7) == ',' && a.at(8) == argNumber &&
		j.Methods == 1 && j.Arguments >= 4 && j.Comments == 0 && a.tail(0) == '>' && (a.tail(1) == '"' || a.tail(1) == '\'') &&
		!a.gap(2)
}
