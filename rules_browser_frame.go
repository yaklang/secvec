package secvec

import "github.com/yaklang/secvec/internal/fieldplan"

// A hidden tracking pixel or an off-screen frame is not an interactive
// overlay. Only accept explicit dimensions with a nontrivial extent.
func frameExtent(v []byte) bool {
	if hasSuffixFoldASCII(v, "px") {
		v = v[:len(v)-2]
	} else if hasSuffixFoldASCII(v, "%") {
		v = v[:len(v)-1]
	}
	return len(v) >= 2 && len(v) <= 5 && v[0] != '0' && fieldplan.TokenUnit(v).HasAny(fieldplan.UnitDecimal)
}

func transparentOpacity(v []byte) bool {
	if hasSuffixFoldASCII(v, "%") {
		return string(v) == "1%" || immediateDelay(v[:len(v)-1])
	}
	whole, frac, dot := takeOperand(v, '.')
	if len(whole) != 0 && !immediateDelay(whole) {
		return false
	}
	if !dot {
		return len(whole) > 0
	}
	// CSS number in [0, 0.01]. Don't parse a prefix of a function,
	// a negative number or a nondecimal spelling.
	return fieldplan.TokenUnit(frac).HasAny(fieldplan.UnitDecimal) && frac[0] == '0' &&
		(len(frac) == 1 || frac[1] == '0' || frac[1] == '1' && (len(frac) == 2 || immediateDelay(frac[2:])))
}

func framePlacement(b []byte, paired bool) bool {
	const (
		opacity = 1 << iota
		position
		top
		left
		hitTest
		width
		height
	)
	seen := 0
	for len(b) != 0 {
		decl, rest, _ := takeOperand(b, ';')
		b = browserSpace(rest)
		key, value := takeBrowserNameBeforeColon(trimScalar(decl))
		var role int
		switch {
		case eqFoldASCII(key, "opacity") && transparentOpacity(value):
			role = opacity
		case eqFoldASCII(key, "position") && (eqFoldASCII(value, "absolute") || eqFoldASCII(value, "fixed")):
			role = position
		case eqFoldASCII(key, "top") && immediateDelay(value):
			role = top
		case eqFoldASCII(key, "left") && immediateDelay(value):
			role = left
		case eqFoldASCII(key, "inset") && immediateDelay(value):
			role = top | left
		case eqFoldASCII(key, "pointer-events") && eqFoldASCII(value, "auto"):
			role = hitTest
		case eqFoldASCII(key, "width") && frameExtent(value):
			role = width
		case eqFoldASCII(key, "height") && frameExtent(value):
			role = height
		default:
			return false
		}
		if seen&role != 0 {
			return false
		}
		seen |= role
	}
	return seen&(opacity|position) == opacity|position && (seen&(top|left) == top|left || paired && seen&hitTest != 0)
}

// Report the attempt to position a nearly invisible, pointer-receiving
// document. Never infer the target's framing policy or a successful
// click from request bytes. A sibling can establish a pass-through
// control, but never supply an attribute of the frame.
func transparentFrame(t browserTag, tail []byte) bool {
	paired := eqFoldASCII(t.name, "button") && !t.selfClosing && !t.disabled
	if paired {
		k, v := takeBrowserNameBeforeColon(withoutTerminator(trimScalar(t.style)))
		i := findByte(tail, '<')
		if !eqFoldASCII(k, "pointer-events") || !eqFoldASCII(v, "none") ||
			i <= 0 || !sliceHasPrefixASCII(tail[i:], "</button>") {
			return false
		}
		var ok bool
		t, tail, ok = browserChild(tail[i+9:], "iframe")
		if !ok {
			return false
		}
	}
	if !eqFoldASCII(t.name, "iframe") || t.frameIneligible || t.selfClosing || t.openValue ||
		t.policy != nil || !sliceHasPrefixASCII(tail, "</iframe>") || !framePlacement(t.style, paired) {
		return false
	}
	target := trimScalar(t.dest)
	return len(target) > 1 && target[0] == '/' && sqlNameByte(target[1]) || browserAuthority(target)
}
