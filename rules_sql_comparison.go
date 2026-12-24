package secvec

import (
	"regexp"
	"sync"
	"unicode/utf8"

	"github.com/yaklang/minirehs/ragel"
)

// A numeric argument followed by a complete SQL operation. An isolated
// literal pair can be a formula. Neither the truth value nor the spelling
// of the integers establishes that it belongs to a predicate.
const (
	sqlHorizontal = `[ \t\v\f]`
	// In an attack witness a closed comment can separate two tokens.
	// Never erase one inside a word or reuse this as a benign separator.
	sqlGap   = `(?:` + sqlHorizontal + `|/\*[^*/!+\r\n]*\*/)+`
	sqlSpace = sqlHorizontal + `*`
	sqlEnd   = sqlSpace + `(?:(?:--|#)` + sqlSpace + `-?` + sqlSpace + `)?`
)

func numericPredicateExpr() string {
	const (
		ws        = sqlSpace
		gap       = sqlGap
		number    = `(?:[0-9]+|0x[0-9a-f]+)`
		literal   = `(?:` + number + `|'[a-z0-9_]+'|"[a-z0-9_]+")`
		comma     = ws + `,` + ws
		list      = literal + `(?:` + comma + literal + `)*`
		group     = `\(` + ws + `(?:select` + gap + `)?` + number + ws + `\)`
		operand   = `(?:` + literal + `|[0-9]+\.[0-9]+|` + group + `)`
		sep       = ws + `(?:/\*[^*\r\n]*\*/` + ws + `)?`
		cmp       = sep + `(?:=|<>|!=|[<>]=?)` + sep + operand
		member    = `in` + ws + `\(` + ws + `(?:` + list + `|select` + gap + number + `)` + ws + `\)`
		rangeTest = `between` + gap + number + gap + `and` + gap + number
		pattern   = `(?:(?:sounds` + gap + `)?like|regexp|rlike)` + gap + literal
		nullTest  = `is` + gap + `(?:not` + gap + `)?null`
		truthTest = gap + `is` + gap + `(?:not` + gap + `)?(?:null|true|false|unknown)`
		relation  = operand + `(?:` + cmp + `(?:` + truthTest + `)?|` + gap + `(?:` + rangeTest + `|` + member + `|` + pattern + `|` + nullTest + `))`

		property = `(?:version|database|user|schema)` + ws + `\(` + ws + `\)`
		source   = `(?:` + property + `|\(` + ws + `select` + gap + property + ws + `\))`
		part     = `substr(?:ing)?` + ws + `\(` + ws + source + comma + number + comma + number + ws + `\)`
		code     = `(?:ascii|ord|length|hex|md5|sha1)` + ws + `\(` + ws + `(?:` + literal + `|` + part + `)` + ws + `\)`
		call     = `(?:` + property + `|` + code + `|(?:char|concat)` + ws + `\(` + ws + list + ws + `\))`
		count    = `\(` + ws + `select` + gap + `count` + ws + `\(` + ws + `\*` + ws + `\)` + gap + `from` + gap + `[a-z_][a-z_0-9]*` + ws + `\)`
		test     = `(?:` + relation + `|` + group + ws + member + `|true|false|` + call + `(?:` + cmp + `)?|` + count + cmp + `)`
	)
	// A decimal or dotted version can also be the interrupted value.
	return `(?:(?:\.[0-9]+){1,3}|` + ws + `=` + ws + number + `)?` + `(?:` + gap + `(?:and|or|xor)` + gap + test + `)+`
}

const sqlOrdinal = `[1-9][0-9]*(?:` + sqlGap + `(?:asc|desc))?`

var ordinalView = regexp.MustCompile(`(?i)^[0-9]+` + sqlGap + `(?:order|group)` + sqlGap + `by` + sqlGap +
	sqlOrdinal + `(?:` + sqlSpace + `,` + sqlSpace + sqlOrdinal + `)*` + sqlEnd + `$`)

func (m *docContextModule) numericSQL(b *ragel.Builder) {
	m.spec.flags.sqlFragment = b.Flag("sql_fragment")
	m.spec.flags.interruptedClause = b.Flag("interrupted_clause")
	m.spec.flags.numericPredicate = b.Flag("numeric_predicate")
	m.spec.flags.numericOrdinals = b.Flag("numeric_ordinals")
	m.spec.flags.encodedPredicate = b.Flag("encoded_numeric_predicate")
	m.spec.flags.numericDisplay = b.Flag("numeric_display")
	m.spec.flags.integerOperation = b.Flag("integer_operation")
}

// The original fragment chains cover embedded statements, assignments
// and paths. Discount only a complete caption or quantity, and only for
// a collision with the unquoted fragment chain. Check the display grammar
// on short values after the stream has seen a connector and a literal pair.
var numericCaption = func() *regexp.Regexp {
	const (
		word  = `[a-z\p{Han}]+`
		space = `[ \t]+`
		words = word + `(?:` + space + word + `){0,2}`
		stop  = `[!?.。！？]`
		units = `(?:\.[0-9]+)?(?:[a-z\p{Han}]{1,8}|(?:,?[ \t]+|\r?\n)` + words + `)` + stop + `?`
		pair  = `[0-9]+` + space + `(?:and|or)` + space + `[0-9]+[ \t]*=[ \t]*[0-9]+`
	)
	return regexp.MustCompile(`(?i)^(?:` + words + space + pair + `(?:` + units + `|` + stop + `)?|` + pair + units + `)$`)
}()

// A clause can have the same shape as a numbered caption. Keep the
// fragment evidence if any other SQL keyword is present.
var captionClause = regexp.MustCompile(`(?i)\b(?:select|union|where|having|limit|from|into|insert|update|delete|drop|is|null|true|false|like|between|not)\b`)

// These display-only patterns are used after a complete field has
// been scanned. Do not activate a machine for every occurrence of a
// short word in a document or identifier. The masks are per track.
var (
	joinedKeyword    = regexp.MustCompile(`[a-z](?:AND|OR )`)
	wordComparison   = regexp.MustCompile(`(?i)^[a-z]{1,64}(?:and|or)[ \t]+[0-9]+[ \t]*=[ \t]*[0-9]+$`)
	integerOperation = regexp.MustCompile(`(?i)^[0-9]+[ \t]+(?:and|or|xor|div|mod)[ \t]+[0-9]+$`)
)

// Only a complete scalar may account for a numeric operation. Gate the
// recognizers on the scanner's per-track histogram. Most fields, including
// plain IDs and timestamps, cannot contain a separated SQL keyword.
func numericTextCandidate(c *ragel.ActionCtx) bool {
	p := c.TrackBytes()
	if len(p) < 6 || c.Track() == ragel.TrackBase64 {
		return false
	}
	mask := &c.Stats().RawByteMask
	if c.Track() == ragel.TrackDecoded {
		mask = &c.Stats().NormByteMask
	}
	const gap = 1<<' ' | 1<<'\t' | 1<<'\f' | 1<<'\v'
	const initial = 1<<('A'-64) | 1<<('O'-64) | 1<<('D'-64) | 1<<('G'-64) | 1<<('X'-64)
	const comment = 1<<'/' | 1<<'*'
	separated := mask[0]&gap != 0 || len(p) <= maxNumericView && mask[0]&comment == comment
	return separated && mask[0]&(1023<<'0') != 0 && mask[1]&(initial|initial<<32) != 0 &&
		(mask[0]&(1<<'=') != 0 || jsonDigit(p[0]) || p[0] <= ' ')
}

func (d *docContextTrackState) numericText(c *ragel.ActionCtx) {
	if !numericTextCandidate(c) {
		return
	}
	p := c.TrackBytes()
	st := c.Stats()
	mask := &st.RawByteMask
	if c.Track() == ragel.TrackDecoded {
		mask = &st.NormByteMask
	}
	f := &d.spec.flags
	if mask[2]|mask[3] == 0 {
		v := p
		for len(v) > 0 && (v[0] == ' ' || v[0] >= '\t' && v[0] <= '\r') {
			v = v[1:]
		}
		if len(v) >= 8 && jsonDigit(v[0]) {
			switch {
			case numericView.Match(v):
				c.SetFlag(f.numericPredicate)
				return
			case ordinalView.Match(v):
				c.SetFlag(f.numericOrdinals)
				return
			}
		}
	}
	if len(p) > maxNumericView {
		return
	}
	if mask[0]&(1<<'=') == 0 {
		if c.Track() == ragel.TrackRaw && jsonDigit(p[0]) && jsonDigit(p[len(p)-1]) && integerOperation.Match(p) {
			c.SetFlag(f.integerOperation)
		}
		return
	}
	if isASCIIAlphaByte(p[0]) && jsonDigit(p[len(p)-1]) && wordComparison.Match(p) && len(c.RawInput()) <= 3*maxNumericView && !joinedKeyword.Match(c.RawInput()) ||
		numericCaption.Match(p) && !captionClause.Match(p) {
		c.SetFlag(f.numericDisplay)
	}
}

func numericDisplay(sc *ragel.Scratch, f *payloadFlagIDs) bool {
	return sc.HasFlag(f.numericDisplay)
}

// Use the same language on a bounded alternative representation. Never
// rewrite the shared tracks or use Unicode normalization on unrelated
// fields. The same grammar covers both views.
var numericView = regexp.MustCompile(`(?i)^[0-9]+` + numericPredicateExpr() + sqlEnd + `$`)

// Decoding an escaped keyword can leave it adjacent to the integer.
// In that case require a complete binary comparison, not a bare word.
var escapedComparison = regexp.MustCompile(`(?i)^[0-9]+(?:and|or|xor)` + sqlGap +
	`[0-9]+` + sqlSpace + `(?:=|<>|!=|[<>]=?)` + sqlSpace + `[0-9]+` + sqlEnd + `$`)

const maxNumericView = 256

// Keep temporary decoding buffers on the stack. Only the short,
// transformed scalar passed to regexp needs reusable backing storage.
var numericViewPool = sync.Pool{New: func() any { return new([maxNumericView]byte) }}

// HTTP can report either operation as SQL. Scoring a transformed
// comparison must not turn an ordinal into a predicate.
func decodedNumericSQL(p []byte, allowOrdinals bool) bool {
	if len(p) < 8 || len(p) > maxNumericView || !jsonDigit(p[0]) {
		return false
	}
	buf := numericViewPool.Get().(*[maxNumericView]byte)
	n := copy(buf[:], p)
	ok := numericView.Match(buf[:n]) || allowOrdinals && ordinalView.Match(buf[:n])
	clear(buf[:n])
	numericViewPool.Put(buf)
	return ok
}

func numericViewCandidate(c *ragel.ActionCtx) bool {
	p := c.TrackBytes()
	if len(p) < 7 || len(p) > maxNumericView || c.Track() == ragel.TrackBase64 {
		return false
	}
	mask := &c.Stats().RawByteMask
	if c.Track() == ragel.TrackDecoded {
		if c.Stats().HexUniEsc != 0 && jsonDigit(p[0]) {
			return true
		}
		mask = &c.Stats().NormByteMask
	}
	return (p[0] == 0xef || jsonDigit(p[0])) &&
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
	// Prefer the same syntax view as the in-scan role projection.
	if n := foldSQLSyntax([]byte(s), &buf); n != 0 && decodedNumericSQL(buf[:n], false) {
		return string(buf[:n])
	}
	if n := foldNumeric([]byte(s), &buf); n != 0 {
		return string(buf[:n])
	}
	return s
}

func matchNumericEncoding(p []byte) bool {
	var buf [maxNumericView]byte
	return foldNumeric(p, &buf) != 0
}

// Interpret a single-byte non-breaking space only inside this restricted
// language. Other malformed sequences, other scripts and mixed fragments
// cannot become evidence through a replacement character or deletion.
func foldNumeric(p []byte, buf *[maxNumericView]byte) int {
	if len(p) > len(buf) {
		return 0
	}
	n := 0
	changed := false
	for len(p) > 0 {
		ch := p[0]
		if ch < utf8.RuneSelf {
			buf[n] = ch
			p = p[1:]
		} else {
			r, size := utf8.DecodeRune(p)
			switch {
			case r >= 0xff01 && r <= 0xff5e:
				buf[n] = byte(r - 0xfee0)
			case r == 0x3000 || r == 0xa0 || ch == 0xa0:
				buf[n] = ' '
			default:
				return 0
			}
			changed = true
			p = p[size:]
		}
		n++
	}
	if !changed || !decodedNumericSQL(buf[:n], false) {
		return 0
	}
	return n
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

// Preserve the public chain vocabulary. Comparisons between arbitrary
// numeric constants need not be tautologies. Keep the entire predicate
// on the same track, beginning at a quote and ending at a line comment.
func (m *docContextModule) quotedComparison(b *ragel.Builder) {
	expr := comparisonSuffix(`[ \t]*`)
	flag := b.Flag("quoted_comparison")
	m.spec.flags.quotedComparison = flag
	id, err := b.DefineASCIIDFA("quoted_comparison", false, expr, 96, ragel.EffectSetFlag(flag))
	if err != nil {
		panic(err)
	}
	lead := safeLitGroupOpt(b, false, "' or ", "\" or ", "' and ", "\" and ", "' xor ", "\" xor ",
		"') or ", "\") or ", "') and ", "\") and ")
	ruleRestartDFA(b, id, b.GuardNotInFence(b.GuardPrevNot('\\', lead)))
}

// A complete comparison or constant projection in one original path.
// Restrict the route prefix to ordinary segments and require a comment
// in every token gap. Paths and query arguments remain separate.
var commentSQLPath = func() *regexp.Regexp {
	const (
		gap        = `/\*\*/`
		predicate  = `(?:and|or|xor)` + gap + `[0-9]+(?:=|<>|!=|[<>]=?)[0-9]+`
		projection = `union` + gap + `(?:all` + gap + `)?select` + gap + `[0-9]+(?:,[0-9]+)*`
	)
	return regexp.MustCompile(`(?i)^/(?:[a-z0-9_-]+/)*[0-9]+` + gap + `(?:` + predicate + `|` + projection + `)$`)
}()

// A path segment can contain a form-style SQL projection. A plus on
// its own has no special meaning. Require a boundary, both keywords,
// a complete list of constant columns and a line comment at the end
// of this segment. This never rewrites the decoded track.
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

// A literal plus is also valid in a path. Require two separators,
// an attached operand, a full comparison and a terminal line comment.
// Ordinary formulae and an isolated comparison are insufficient.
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
