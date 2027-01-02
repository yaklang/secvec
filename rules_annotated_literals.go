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
