package secvec

import "github.com/yaklang/minirehs/ragel"

// A source highlighter can quote a command across several arguments.
// Require a whole series of calls, each with a name and rows of literal
// tokens. Any interpolated argument, statement or broken annotation
// outside that grammar prevents acceptance at EOF.
func (m *docContextModule) annotatedLiterals(b *ragel.Builder) {
	const (
		text       = `(?:[^"\\\[\]\r\n]|\\[^\r\n])`
		annotation = `\[(?:keyword|string|comment) ` + text + `+\]`
		body       = `(?:` + text + `|` + annotation + `)*"`
		newline    = `,[ \t]*\r?\n[ \t]*"`
		rows       = `(?:` + newline + body + `)+\);[ \t\r\n]*`
		call       = `[a-zA-Z_][a-zA-Z_0-9]*\("[a-zA-Z_0-9-]+"` + newline + annotation + body + rows
	)
	flag := b.Flag("annotated_literal_rows")
	m.spec.flags.annotatedLiterals = flag
	dfa, err := b.DefineASCIIDFA("annotated_literal_rows", false, `[A-Za-z]+\]`+body+rows+`(?:`+call+`)+`, 384, ragel.EffectSetFlag(flag))
	if err != nil {
		panic(err)
	}
	b.OnMatch(b.GuardOffsetBelow(97, b.Lit(`"[keyword `)), func(c *ragel.ActionCtx) {
		if c.Track() == ragel.TrackRaw && startsLiteralRows(c.Lookbehind(96)) {
			c.EnterDFA(dfa)
		}
	})
}

// Only the first call can start the recognizer. Consume its name and
// first quoted identifier from the trigger's fixed lookbehind.
func startsLiteralRows(p []byte) bool {
	for len(p) > 0 && trimWSLUT[p[0]] {
		p = p[1:]
	}
	if len(p) == 0 || !isASCIIAlphaByte(p[0]) {
		return false
	}
	isName := func(c byte) bool { return isASCIIAlphaByte(c) || jsonDigit(c) || c == '_' }
	for len(p) > 0 && isName(p[0]) {
		p = p[1:]
	}
	if len(p) < 5 || p[0] != '(' || p[1] != '"' || !isName(p[2]) {
		return false
	}
	p = p[2:]
	for len(p) > 0 && (isName(p[0]) || p[0] == '-') {
		p = p[1:]
	}
	if len(p) < 3 || p[0] != '"' || p[1] != ',' {
		return false
	}
	line := false
	for _, c := range p[2:] {
		if !trimWSLUT[c] {
			return false
		}
		line = line || c == '\n'
	}
	return line
}

// A rendering must account for the exact same single cue on every
// observed track. Keep commands with an actual program argument or
// any additional operation eligible for normal document ranking.
func (s *payloadStream) annotatedCommand(c ragel.ChainID) bool {
	sc := s.ws.sc
	st := &sc.Stats
	if st.URLEncBytes != 0 || st.HTMLEntCount != 0 || st.HexUniEsc != 0 || st.NestedLayers > 1 || st.HighBytes != 0 ||
		st.Freq['['] < 4 || st.Freq['['] != st.Freq[']'] || st.QuotesDouble < 10 {
		return false
	}
	var from, to int
	for _, tr := range [...]ragel.TrackKind{ragel.TrackRaw, ragel.TrackDecoded} {
		if tr == ragel.TrackDecoded && !st.HasDecoded {
			break
		}
		hit, ok := unfencedSpan(sc, tr, c)
		if !ok || sc.TrackUnfencedHits(tr, c) != 1 || !onlyDocumentHits(sc, tr, 1<<c) {
			return false
		}
		lo, hi, ok := sc.TrackRawRange(tr, hit.from, hit.to)
		if !ok || lo < 0 || hi <= lo || hi > len(s.bytes) || tr == ragel.TrackDecoded && (lo != from || hi != to) {
			return false
		}
		from, to = lo, hi
	}
	b := s.bytes
	if c == s.engine.ids.cmdWinPS {
		return from >= 2 && string(b[from-2:from]) == "] " && to+4 <= len(b) && string(b[to:to+4]) == " `\","
	}
	if from < 2 || string(b[from-2:from]) != "\" " || to-from < 3 || string(b[from:from+3]) != "&& " {
		return false
	}
	// The option must take a bare filename followed by an annotated
	// string. Never step past another operator or a literal boundary.
	if to+4 >= len(b) || b[to] != '-' || !isASCIIAlphaByte(b[to+1]) || b[to+2] != ' ' {
		return false
	}
	i := to + 3
	for i < len(b) && i-to < 48 && (isASCIIAlphaByte(b[i]) || jsonDigit(b[i]) || b[i] == '-' || b[i] == '_' || b[i] == '.') {
		i++
	}
	const marker = " [string "
	return i > to+3 && i+len(marker) <= len(b) && string(b[i:i+len(marker)]) == marker
}
