package secvec

import (
	"bytes"

	"github.com/yaklang/minirehs/ragel"
)

// Probe the immediate neighbors of a direct-call hit. The property must
// flow into that call, terminate its block and start a line comment at a
// closing tag. A function name, an article or a DOM reference is not enough.
var browserCallbackEdgePlan = func() *ragel.BytePatternPlan {
	p, err := ragel.CompileBytePatternPlan(ragel.BytePatternSpec{
		Patterns: []ragel.BytePattern{{ID: 0, Text: ");};//</"}},
	})
	if err != nil {
		panic(err)
	}
	return p
}()

func browserCallbackEnd(b []byte, hit payloadSpan) int {
	if hit.from < 2 || hit.to >= len(b) || b[hit.from-2] != ')' || b[hit.from-1] != '{' {
		return 0
	}
	call := b[hit.from:hit.to]
	if !httpEqualFold(call, "alert(document.") && !httpEqualFold(call, "confirm(document.") && !httpEqualFold(call, "prompt(document.") {
		return 0
	}
	i := hit.to
	switch {
	case httpHasPrefixFold(b[i:], "domain"), httpHasPrefixFold(b[i:], "cookie"):
		i += 6
	default:
		return 0
	}
	const edge = ");};//</"
	if browserCallbackEdgePlan.MatchPrefix(b[i:]) == 0 {
		return 0
	}
	i += len(edge)
	start := i
	for i < len(b) && i-start < 20 && isASCIIAlphaByte(b[i]) {
		i++
	}
	if i == start || i == len(b) || b[i] != '>' {
		return 0
	}
	return i + 1
}

// Require an independent interruption in a leading, quoted resource.
// Preserve '+' and distinguish a JSON escape from a decoded line break.
// For a JSON member account for every quote in the original scan using
// only the two bounded edges. A second field between them is a veto.
func disruptedResource(b []byte, before, end, quotes int, member bool) bool {
	a := 0
	if member {
		a = bytes.IndexByte(b[:min(before, 48)], '<')
		lo, hi, escaped := memberBeforeLink(b, a)
		if escaped || lo != 2 || hi <= lo || end >= len(b) || b[end] != '"' || len(b)-end > 48 || !httpFieldName(b[lo:hi]) {
			return false
		}
	} else if end != len(b) {
		return false
	}
	if before < a+3 || b[a] != '<' || !isASCIIAlphaByte(b[a+1]) {
		return false
	}
	h := b[a:min(before, a+64)]
	z := bytes.IndexByte(h, '>')
	if z < 0 {
		return false
	}
	h = h[:z]
	i := bytes.IndexByte(h, '=')
	if i < 2 {
		return false
	}
	value := h[i+1:]
	prefix, cr, lf := "\"//", "\r", "\n"
	if member {
		prefix, cr, lf = `\"//`, `\r`, `\n`
		remaining := quotes - 3 - ragel.CountByte(b[end:], '"')
		for j, c := range h {
			if c == '"' {
				if j == 0 || h[j-1] != '\\' {
					return false
				}
				remaining--
			}
		}
		if remaining != 0 {
			return false
		}
	}
	value, ok := bytes.CutPrefix(value, []byte(prefix))
	if !ok {
		return false
	}
	value = bytes.TrimPrefix(value, []byte(cr))
	value, ok = bytes.CutPrefix(value, []byte(lf))
	return ok && len(value) >= 2 && (value[0] == ')' || value[0] == '}') && value[1] == ';'
}

func (s *payloadStream) callbackWitness(r *PayloadDetection) bool {
	if r.Alert || r.Prediction.AllowlistVetoed || s.sum.inCodeFence || len(s.raw) != len(s.bytes) || len(s.raw) < 40 || len(s.raw) > 3*ragel.MaxLayoutBytes {
		return false
	}
	sc := s.ws.sc
	st := &sc.Stats
	member := s.raw[0] == '{'
	if st.HasFences || st.NullBytes != 0 || st.B64Len != 0 || st.BytesTotal != len(s.raw) {
		return false
	}
	b, tr := s.raw, ragel.TrackRaw
	if !member && s.raw[0] != '<' {
		if !st.HasDecoded || !httpHasPrefixFold(s.raw, "%3c") || st.URLEncBytes == 0 || st.Freq['&'] != 0 || st.QueryPlusDecoded {
			return false
		}
		b, tr = sc.NormBytes(), ragel.TrackDecoded
	}
	hit, ok := unfencedSpan(sc, tr, s.engine.ids.xssDirectCall)
	if !ok {
		return false
	}
	end := browserCallbackEnd(b, hit)
	if end == 0 || !disruptedResource(b, hit.from, end, int(st.Freq['"']), member) {
		return false
	}
	lo, hi, ok := sc.TrackRawRange(tr, hit.from, end)
	if !ok || lo >= hi || hi > len(s.raw) {
		return false
	}
	r.Alert, r.Review = true, false
	r.Source, r.Family, r.Risk = PayloadFromBehavior, ClassXSS, 1
	r.Evidence = PayloadMatch{ByteStart: lo, ByteEnd: hi, Localized: true, Decoded: tr == ragel.TrackDecoded, DominantChain: "interrupted_browser_callback"}
	return true
}
