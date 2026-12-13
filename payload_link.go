package secvec

import "github.com/yaklang/minirehs/ragel"

// A link role must be a complete terminal component. Keep the original
// case for camel case boundaries even if the scanner folded the track.
func linkRole(name []byte) bool {
	if len(name) < 3 || len(name) > 40 || !isASCIIAlphaByte(name[0]) {
		return false
	}
	for _, b := range name {
		if !isASCIIAlphaByte(b) && !jsonDigit(b) && b != '_' && b != '-' {
			return false
		}
	}
	for _, role := range [...]string{"url", "uri", "href", "src", "action", "link", "redirect", "target"} {
		if !httpHasSuffixFold(name, role) {
			continue
		}
		i := len(name) - len(role)
		return i == 0 || name[i-1] == '_' || name[i-1] == '-' ||
			name[i] >= 'A' && name[i] <= 'Z' && (jsonDigit(name[i-1]) || name[i-1] >= 'a' && name[i-1] <= 'z')
	}
	return false
}

// Local JSON member immediately before a recorded URI. The containing
// object may be incomplete. Never cross a key escape, value or line.
// The limits below are independent of the size of the containing document.
func memberBeforeLink(b []byte, at int) (lo, hi int, escaped bool) {
	if at < 7 || at > len(b) || b[at-1] != '"' {
		return
	}
	before := func(i int) int {
		for k := 0; k < 4 && i >= 0 && (b[i] == ' ' || b[i] == '\t'); k++ {
			i--
		}
		return i
	}
	// A nested member may appear before the decoder's first trigger.
	// Its opening, closing and value quotes must use the same spelling.
	escape := 0
	if b[at-2] == '\\' {
		escape = 1
	}
	i := before(at - 2 - escape)
	if i < 1 || b[i] != ':' {
		return
	}
	i = before(i - 1)
	if i < 4 || b[i] != '"' || (b[i-1] == '\\') != (escape == 1) {
		return
	}
	i -= escape
	for j := i - 1; j > 0 && i-j <= 41; j-- {
		if b[j] != '"' {
			continue
		}
		if (b[j-1] == '\\') != (escape == 1) {
			break
		}
		k := before(j - 1 - escape)
		if k >= 0 && (b[k] == '{' || b[k] == ',') {
			return j + 1, i, escape == 1
		}
		break
	}
	return
}

// Join the observed scheme to an adjacent call with one simple operand.
// Bound the argument to a small scalar. A reference, an inert placeholder,
// a name elsewhere in the field or an unclosed call is not a witness.
func linkCallEnd(b []byte, p payloadSpan) int {
	if p.from < 0 || p.from >= p.to || p.to > len(b) || !httpEqualFold(b[p.from:p.to], "javascript:") {
		return 0
	}
	i := p.to
	for _, op := range [...]string{"alert(", "prompt(", "confirm(", "eval(", "fetch(", "window.open(", "document.write("} {
		if httpHasPrefixFold(b[i:], op) {
			i += len(op)
			break
		}
	}
	if i == p.to || i >= len(b) {
		return 0
	}
	quoted := b[i] == '\''
	if quoted {
		i++
	}
	j := i
	digits := !quoted && jsonDigit(b[i])
	for i < len(b) && i-j < 64 {
		c := b[i]
		if digits && !jsonDigit(c) {
			break
		}
		if !isASCIIAlphaByte(c) && !jsonDigit(c) && c != '_' && !(quoted && (c == ' ' || c == '-' || c == '.')) {
			break
		}
		i++
	}
	if j == i || i >= len(b) {
		return 0
	}
	if quoted {
		if b[i] != '\'' {
			return 0
		}
		i++
	}
	if i >= len(b) || b[i] != ')' {
		return 0
	}
	i++
	if i < len(b) && b[i] == ';' {
		i++
	}
	return i
}

func (s *payloadStream) linkWitness(r *PayloadDetection) bool {
	if r.Alert || r.Prediction.AllowlistVetoed || s.sum.inCodeFence || len(s.raw) != len(s.bytes) || len(s.raw) < 16 || s.raw[0] != '{' && s.raw[0] != '[' {
		return false
	}
	sc := s.ws.sc
	if sc.Stats.HasFences || sc.Stats.NullBytes != 0 {
		return false
	}
	for _, tr := range [...]ragel.TrackKind{ragel.TrackRaw, ragel.TrackDecoded} {
		if tr == ragel.TrackDecoded && !sc.Stats.HasDecoded {
			break
		}
		p, ok := unfencedSpan(sc, tr, s.engine.ids.xssPseudoProto)
		if !ok {
			continue
		}
		b := s.bytes
		if tr == ragel.TrackDecoded {
			b = sc.NormBytes()
		}
		lo, hi, escaped := memberBeforeLink(b, p.from)
		if lo >= hi {
			continue
		}
		a, z, ok := sc.TrackRawRange(tr, lo, hi)
		if !ok || !linkRole(s.raw[a:z]) {
			continue
		}
		end := linkCallEnd(b, p)
		if end == 0 || end >= len(b) || !escaped && b[end] != '"' || escaped && (b[end] != '\\' || end+1 >= len(b) || b[end+1] != '"') {
			continue
		}
		x, y, ok := sc.TrackRawRange(tr, p.from, end)
		if !ok {
			continue
		}
		r.Alert, r.Review = true, false
		r.Family, r.Source, r.Risk = ClassXSS, PayloadFromBehavior, 1
		r.Evidence = PayloadMatch{ByteStart: x, ByteEnd: y, Localized: true, Decoded: tr == ragel.TrackDecoded, DominantChain: "script_link"}
		return true
	}
	return false
}
