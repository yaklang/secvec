package secvec

import (
	"unicode/utf8"

	"github.com/yaklang/minirehs/ragel"
)

// A numeric argument followed by a complete SQL operation. An isolated
// literal pair can be a formula. Neither the truth value nor the spelling
// of the integers establishes that it belongs to a predicate.
const (
	sqlHorizontal = `[ \t\v\f]`
	sqlGap        = `(?:` + sqlHorizontal + `|/\*[^*/!+\r\n]*\*/)+`
	sqlSpace      = sqlHorizontal + `*`
	sqlEnd        = sqlSpace + `(?:(?:--|#)` + sqlSpace + `-?` + sqlSpace + `)?`
	maxNumericView = 256
)

var secVecSQLExprPlan = ragel.CompileSQLExprPlan(ragel.SQLExprSpec{
	MaxBytes:           maxNumericView,
	MaxLongPrefixBytes: 8192,
	FoldPlan:           sqlFoldPlan,
	FoldRequireTag:     syntaxQuoteGap,
	PercentPlan:        containerPlan,
	PropertyFuncs:      []string{"version", "database", "user", "schema"},
	CodeFuncs:          []string{"ascii", "ord", "length", "hex", "md5", "sha1"},
	DelayFuncs:         []string{"sleep", "pg_sleep", "benchmark"},
	StatementVerbs: []string{
		"select", "exec", "execute", "begin", "copy", "create", "call",
		"declare", "drop", "set", "update", "insert", "delete", "attach",
	},
	AlternateBoolTokens: []string{"naq", "be", "kbe"},
	CaptionExcludeWords: []string{
		"select", "union", "where", "having", "limit", "from", "into",
		"insert", "update", "delete", "drop", "is", "null", "true",
		"false", "like", "between", "not",
	},
})

func (m *docContextModule) numericSQL(b *ragel.Builder) {
	f := &m.spec.flags
	f.sqlFragment = b.Flag("sql_fragment")
	f.interruptedClause = b.Flag("interrupted_clause")
	f.numericPredicate = b.Flag("numeric_predicate")
	f.numericOrdinals = b.Flag("numeric_ordinals")
	f.encodedPredicate = b.Flag("encoded_numeric_predicate")
	f.numericDisplay = b.Flag("numeric_display")
	f.integerOperation = b.Flag("integer_operation")
	f.joinedKeyword = b.Flag("sql_joined_keyword")
	f.sqlQuotedNameSOI = b.Flag("sql_quoted_name_soi")
	f.escapedComparison = b.Flag("sql_escaped_comparison")

	lowerMask := ragel.BuildByteSetMask("abcdefghijklmnopqrstuvwxyz")
	b.RuleFlag(f.joinedKeyword, b.GuardTrack(ragel.TrackMaskRaw, b.GuardPrevInSet(lowerMask, ragel.Alt(b.Lit("AND"), b.Lit("OR ")))))
	sqlNameMask := ragel.BuildByteSetMask("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_")
	b.DefineParallelDFA("sql_quoted_name_soi", true, func(d *ragel.ParallelDFABuilder) {
		q := d.NewState("q")
		d.OnSet(d.Start(), "'\"", q)
		d.OnMask(q, sqlNameMask, ragel.DeadDFAState, ragel.EffectSetFlag(f.sqlQuotedNameSOI))
	})
	escExpr := `(?i:[0-9]+(?:and|or|xor)` + sqlGap + `[0-9]+` + sqlSpace + `(?:=|<>|!=|[<>]=?)` + sqlSpace + `[0-9]+` + sqlEnd + `)`
	if _, err := b.DefineASCIIDFA("escaped_cmp", true, escExpr, 192, ragel.EffectSetFlag(f.escapedComparison)); err != nil {
		panic("escaped_cmp: " + err.Error())
	}
}

// Only a complete scalar may account for a numeric operation. Gate the
// recognizers on the scanner's per-track histogram. Most fields, including
// plain IDs and timestamps, cannot contain a separated SQL keyword.
func numericTextCandidate(c *ragel.ActionCtx) bool {
	n := c.TrackLen()
	if n < 6 || c.Track() == ragel.TrackBase64 {
		return false
	}
	t, mask, valid := c.TrackEnvelope()
	if mask == nil {
		mask = &c.Stats().RawByteMask
		if c.Track() == ragel.TrackDecoded {
			mask = &c.Stats().NormByteMask
		}
	}
	const gap = 1<<' ' | 1<<'\t' | 1<<'\f' | 1<<'\v'
	const initial = 1<<('A'-64) | 1<<('O'-64) | 1<<('D'-64) | 1<<('G'-64) | 1<<('X'-64)
	const comment = 1<<'/' | 1<<'*'
	separated := mask[0]&gap != 0 || n <= maxNumericView && mask[0]&comment == comment
	headOK := !valid || t.LeadWS > 0 || jsonDigit(t.FirstByte) || t.FirstByte <= ' '
	return separated && mask[0]&(1023<<'0') != 0 && mask[1]&(initial|initial<<32) != 0 &&
		(mask[0]&(1<<'=') != 0 || headOK)
}

func (d *docContextTrackState) numericText(c *ragel.ActionCtx) {
	if !numericTextCandidate(c) {
		return
	}
	f := &d.spec.flags
	switch secVecSQLExprPlan.EvalNumericTextTrack(c, f.joinedKeyword) {
	case ragel.NumericTextPredicate:
		c.SetFlag(f.numericPredicate)
	case ragel.NumericTextOrdinal:
		c.SetFlag(f.numericOrdinals)
	case ragel.NumericTextIntOp:
		c.SetFlag(f.integerOperation)
	case ragel.NumericTextDisplay:
		c.SetFlag(f.numericDisplay)
	}
}

func numericDisplay(sc *ragel.Scratch, f *payloadFlagIDs) bool {
	return sc.HasFlag(f.numericDisplay)
}

// HTTP can report either operation as SQL. Scoring a transformed
// comparison must not turn an ordinal into a predicate.
func decodedNumericSQL(p []byte, allowOrdinals bool) bool {
	return secVecSQLExprPlan.EvalNumericBytes(p, allowOrdinals)
}

func numericViewCandidate(c *ragel.ActionCtx) bool {
	n := c.TrackLen()
	if n < 7 || n > maxNumericView || c.Track() == ragel.TrackBase64 {
		return false
	}
	t, mask, valid := c.TrackEnvelope()
	if !valid || t.LeadWS > 0 {
		return false
	}
	p0 := t.FirstByte
	if c.Track() == ragel.TrackDecoded {
		if c.Stats().HexUniEsc != 0 && jsonDigit(p0) {
			return true
		}
	}
	return (p0 == 0xef || jsonDigit(p0)) &&
		(mask[3]&(1<<(0xef-192)|1<<(0xe3-192)) != 0 || mask[2]&(1<<(0xa0-128)) != 0)
}

// NumericSQLScoringView returns the original input unless a short scalar
// becomes a complete numeric predicate after folding width or space.
// This view is for scoring only. Keep the original for logs, byte ranges
// and transport decisions. Do not apply to a whole request or a field name.
func NumericSQLScoringView(s string) string {
	if len(s) < 8 || len(s) > maxNumericView || s[0] < utf8.RuneSelf && !jsonDigit(s[0]) {
		return s
	}
	var buf [maxNumericView]byte
	if n := foldSQLSyntax([]byte(s), &buf); n != 0 && decodedNumericSQL(buf[:n], false) {
		return string(buf[:n])
	}
	if n := foldNumeric([]byte(s), &buf); n != 0 {
		return string(buf[:n])
	}
	return s
}

func foldNumeric(p []byte, buf *[maxNumericView]byte) int {
	return secVecSQLExprPlan.FoldNumericBytes(p, buf[:])
}

func comparisonSuffix(gap string) string {
	const integer = `[0-9]{1,20}`
	return gap + integer + gap + `(?:=|<>|!=|[<>]=?)` + gap + integer + gap + `(?:--|#)` + gap + `-?` + gap
}

func ruleRestartDFA(b *ragel.Builder, id ragel.DFAID, e ragel.Expr) {
	if r, ok := any(b).(interface {
		RuleRestartDFA(ragel.DFAID, ragel.Expr)
	}); ok {
		r.RuleRestartDFA(id, e)
		return
	}
	b.OnMatch(e, func(c *ragel.ActionCtx) {
		c.RestartDFA(id)
	})
}

func (m *docContextModule) quotedComparison(b *ragel.Builder) {
	expr := comparisonSuffix(`[ \t]*`)
	flag := b.Flag("quoted_comparison")
	m.spec.flags.quotedComparison = flag
	id, err := b.DefineASCIIDFA("quoted_comparison", false, expr, 96, ragel.EffectSetFlag(flag))
	if err != nil {
		panic(err)
	}
	lead := safeLitGroup(b, "' or ", "\" or ", "' and ", "\" and ", "' xor ", "\" xor ",
		"') or ", "\") or ", "') and ", "\") and ")
	ruleRestartDFA(b, id, b.GuardNotInFence(b.GuardPrevNot('\\', lead)))
}

func (m *docContextModule) pathProjection(b *ragel.Builder) {
	const (
		space = `[+\t ]+`
		opt   = `[+\t ]*`
		item  = `(?:null|[0-9]{1,20})`
		list  = item + `(?:` + opt + `,` + opt + item + `)*`
		expr  = `(?i:` + opt + `(?:(?:all|distinct)` + space + `)?select` + space +
			list + opt + `(?:--|#)` + opt + `-?` + opt + `)`
	)
	flag := b.Flag("path_projection")
	m.spec.flags.pathProjection = flag
	id, err := b.DefineASCIIDFA("path_projection", false, expr, 192, ragel.EffectSetFlag(flag))
	if err != nil {
		panic(err)
	}
	boundary := ragel.BuildByteSetMask("+\t )'\"")
	ruleRestartDFA(b, id, b.GuardNotInFence(b.GuardPrevInSet(boundary, b.AnyLitI("union+", "union "))))
}

func (m *docContextModule) pathPredicate(b *ragel.Builder) {
	expr := comparisonSuffix(`[+ \t]*`)
	flag := b.Flag("path_predicate")
	m.spec.flags.pathPredicate = flag
	id, err := b.DefineASCIIDFA("path_predicate", false, expr, 96, ragel.EffectSetFlag(flag))
	if err != nil {
		panic(err)
	}
	left := ragel.BuildByteSetMask("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_)'\"")
	ruleRestartDFA(b, id, b.GuardNotInFence(b.GuardPrevInSet(left, b.AnyLitI("+and+", "+or+", "+xor+"))))
	ruleRestartDFA(b, id, b.GuardTrack(ragel.TrackMaskDecoded, b.GuardNotInFence(b.GuardPrevInSet(left, b.AnyLitI(" and ", " or ", " xor ")))))
}
