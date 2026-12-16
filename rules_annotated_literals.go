package secvec

import (
	"bytes"

	"github.com/yaklang/minirehs/ragel"
)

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
	b.OnMatch(b.Lit(`"[keyword `), func(c *ragel.ActionCtx) {
		if c.Track() == ragel.TrackRaw && c.MatchStart() <= 96 && startsLiteralRows(c.Lookbehind(96)) {
			c.EnterDFA(dfa)
		}
	})
}

func startsLiteralRows(prefix []byte) bool {
	name, label, ok := bytes.Cut(bytes.TrimSpace(prefix), []byte(`("`))
	if !ok || len(name) == 0 || !isASCIIAlphaByte(name[0]) || !bytes.HasSuffix(label, []byte(`",`)) || len(label) < 3 || bytes.IndexByte(prefix, '\n') < 0 {
		return false
	}
	for _, c := range name {
		if !isASCIIAlphaByte(c) && !jsonDigit(c) && c != '_' {
			return false
		}
	}
	for _, c := range label[:len(label)-2] {
		if !isASCIIAlphaByte(c) && !jsonDigit(c) && c != '_' && c != '-' {
			return false
		}
	}
	return true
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
		if !ok || tr == ragel.TrackDecoded && (lo != from || hi != to) {
			return false
		}
		from, to = lo, hi
	}
	b := s.bytes
	if c == s.engine.ids.cmdWinPS {
		return from >= 2 && string(b[from-2:from]) == "] " && bytes.HasPrefix(b[to:], []byte(" `\","))
	}
	if from < 2 || string(b[from-2:from]) != "\" " || !bytes.HasPrefix(b[from:to], []byte("&& ")) {
		return false
	}
	after := b[to:min(len(b), to+48)]
	i := bytes.Index(after, []byte("[string "))
	return i > 0 && bytes.IndexAny(after[:i], "\"\\\r\n;&|") < 0
}
