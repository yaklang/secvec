package secvec

import (
	"regexp"
	"strings"

	"github.com/yaklang/minirehs/ragel"
)

// These forms need a complete scalar. Require either an interrupted
// literal and SQL syntax or a comment at the end of a numeric clause.
// A standalone clause from a report builder has neither witness.
const (
	sqlBreak    = `(?:[0-9]{0,20}['"]\)?|[0-9]+)`
	sqlStop     = sqlSpace + `(?:--|#)` + sqlSpace + `-?` + sqlSpace
	sqlOrdinals = `(?:order|group)` + sqlGap + `by` + sqlGap + sqlOrdinal +
		`(?:` + sqlSpace + `,` + sqlSpace + sqlOrdinal + `)*`
	sqlIdent  = `[a-z_][a-z_0-9]*`
	sqlOffset = `limit` + sqlGap + `[0-9]+` + sqlGap + `offset` + sqlGap + `[0-9]+`
	sqlCmpOp  = sqlSpace + `(?:=|<>|!=|[<>]=?)` + sqlSpace
)

var interruptedSQL = func() *regexp.Regexp {
	const (
		branch      = `if` + sqlSpace + `\(` + sqlSpace + `[0-9]+` + sqlCmpOp + `[0-9]+(?:` + sqlSpace + `,` + sqlSpace + `[0-9]+){2}` + sqlSpace + `\)`
		conditional = `order` + sqlGap + `by` + sqlGap + branch
		order       = sqlBreak + sqlGap + `(?:` + sqlOrdinals + `|` + conditional + `|` + sqlOffset + `)` + sqlStop
		// Both sides of a quoted comparison use the same delimiter.
		equal = `(?:[0-9]{1,20}` + sqlCmpOp + `[0-9]{1,20}|[0-9]{1,20}'` + sqlCmpOp + `'[0-9]{1,20}'?|'[a-z0-9_ ]*'` + sqlCmpOp + `'[a-z0-9_]+'?|"[a-z0-9_ ]*"` + sqlCmpOp + `"[a-z0-9_]+"?)`
		// Vertical space can separate an interrupted string predicate.
		// Never use it to join a numeric caption to another line.
		join      = "(?:" + sqlGap + "|[\r\n]+)"
		callTest  = `[0-9]{0,20}['"]\)?` + join + `(?:and|or|xor)` + join + sqlIdent + sqlSpace + `\(` + sqlSpace + `[0-9]+` + sqlSpace + `\)(?:` + sqlCmpOp + `[0-9]+)?` + sqlStop
		predicate = `[0-9]{0,20}['"]\)?` + join + `(?:and|or|xor)` + join + equal + sqlEnd
		assign    = `set` + sqlGap + `@@?` + sqlIdent + sqlSpace + `=` + sqlSpace + `(?:[0-9]+|'[a-z0-9_]*'|"[a-z0-9_]*")`
		statement = sqlBreak + sqlSpace + `;` + sqlSpace + assign + sqlSpace + `;?` + sqlStop
	)
	// Internal comments can split operators. Only accept this stronger
	// signal between an interrupted value and a complete projection.
	word := func(k string) string { return strings.Join(strings.Split(k, ""), "(?:/[*][^*/!+\r\n]*[*]/)?") }
	separated := sqlBreak + sqlGap + word("union") + sqlGap + word("select") + sqlGap +
		"(?:[0-9]+|null)(?:" + sqlSpace + "," + sqlSpace + "(?:[0-9]+|null))+" + sqlStop
	projection := sqlBreak + sqlGap + word("union") + sqlGap + "(?:" + word("all") + sqlGap + ")?" + word("select") + sqlGap + sqlIdent +
		"(?:" + sqlSpace + "," + sqlSpace + sqlIdent + ")*" + sqlGap + "from" + sqlGap + sqlIdent + sqlEnd
	stored := `(?:call|exec|execute)` + sqlGap + sqlIdent + sqlSpace + `\(` + sqlSpace + `'` + sqlIdent + `'` + sqlSpace + `,` + sqlSpace + `'select` + sqlGap + `[0-9]+'` + sqlSpace + `\)` + sqlStop
	return regexp.MustCompile(`(?i)^(?:` + stored + `|` + order + `|` + predicate + `|` + statement + "|" + separated + "|" + projection + "|" + callTest + `)$`)
}()

// An altered keyword in an otherwise complete query is distinct from
// ordinary Unicode text or a single database term. Keep this recognizer
// off the original ASCII track.
var obscuredQuery = func() *regexp.Regexp {
	const (
		item       = `(?:` + sqlIdent + `|[0-9]+|\*|\(` + sqlIdent + `\)|(?:database|user|schema|version)\(\))`
		items      = item + `(?:` + sqlSpace + `,` + sqlSpace + item + `)*`
		projection = `select` + sqlGap + items
		source     = sqlGap + `from` + sqlGap + sqlIdent
		quotedTaut = `'[a-z0-9_]*'(?:` + sqlSpace + `(?:or|and)` + sqlSpace + `'?[a-z0-9_]+'=` + sqlSpace + `'[a-z0-9_]+')?`
		filter     = sqlGap + `where` + sqlGap + `(?:` + sqlIdent + `|[0-9]+)` + sqlCmpOp + `(?:[0-9]+|` + quotedTaut + `)`
		unionLead  = `(?:[0-9]{0,20}['"]\)?` + sqlSpace + `|[0-9]+` + sqlSpace + `)?`
		union      = unionLead + `union` + sqlGap + `(?:all` + sqlGap + `)?` + projection + `(?:` + source + `)?`
		mutation   = `(?:drop` + sqlGap + `(?:table|database)|delete` + sqlGap + `from)` + sqlGap + sqlIdent
		insert     = "insert" + sqlGap + "into" + sqlGap + sqlIdent + sqlGap + "values" + sqlSpace + "\\(" + sqlSpace + "[0-9]+" + sqlSpace + "\\)"
		condition  = "(?:or|and|xor)" + sqlGap + "[0-9]+" + sqlCmpOp + "[0-9]+" + sqlStop
		numWhere   = "[0-9]+" + sqlGap + "where" + sqlGap + "[0-9]+" + sqlCmpOp + "[0-9]+" + sqlStop
		numDelay   = `[0-9]+['"]?` + sqlGap + `(?:and|or)` + sqlGap + `(?:[0-9]+` + sqlCmpOp + `[0-9]+` + sqlGap + `(?:` + sqlIdent + sqlGap + `)?)?(?:(?:sleep|pg_sleep|benchmark)` + sqlSpace + `\(` + sqlSpace + `[0-9]+` + sqlSpace + `\)|` + sqlIdent + `)` + sqlStop
	)
	return regexp.MustCompile("(?i)^(?:(?:" + projection + source + "(?:" + filter + ")?|" + union + "|(?:[0-9]+;" + sqlSpace + ")?" + mutation + "|" + insert + ")" + sqlEnd + "|" + condition + "|" + numWhere + "|" + numDelay + ")$")
}()

func sqlFragmentCandidate(c *ragel.ActionCtx) bool {
	p := c.TrackBytes()
	if len(p) < 3 || c.Track() == ragel.TrackBase64 {
		return false
	}
	m := &c.Stats().RawByteMask
	if c.Track() == ragel.TrackDecoded {
		m = &c.Stats().NormByteMask
	}
	// Every ASCII form has a token separator. Check the existing mask
	// before invoking the grammar, especially on dates, versions and IDs.
	const gap = 1<<' ' | 1<<'\t' | 1<<'\v' | 1<<'\f' | 1<<'\r' | 1<<'\n'
	const comment = 1<<'/' | 1<<'*'
	const quote = 1<<'\'' | 1<<'"'
	const stop = 1<<'#' | 1<<'-'
	const initial = (1<<('A'-64) | 1<<('O'-64) | 1<<('X'-64) | 1<<('G'-64) |
		1<<('S'-64) | 1<<('L'-64) | 1<<('U'-64)) * 0x100000001
	if len(p) > maxNumericView {
		return len(p) <= 8192 && m[0]&quote != 0 && m[0]&stop != 0 && m[0]&(1<<'=') != 0 && isASCIIAlphaByte(p[0])
	}
	if m[2]|m[3] == 0 && (c.Track() != ragel.TrackDecoded || c.Stats().EvasionUnicodeHits == 0) {
		// A quoted string starting with text cannot be an interrupted
		// prefix. Only whitespace, an optional closing parenthesis or a
		// statement separator can follow the terminating quote.
		if (p[0] == '\'' || p[0] == '"') && sqlNameByte(p[1]) &&
			(c.Track() != ragel.TrackDecoded || c.Stats().CommentHits == 0 || c.Stats().URLEncBytes == 0) {
			return false
		}
		if len(p) >= 15 && (p[0]|32) == 's' && m[0]&gap != 0 && m[1]&(1<<('F'-64)|1<<('f'-64)) != 0 {
			return true
		}
		if m[0]&quote != 0 && (m[0]&gap != 0 && m[0]&(1<<'='|1<<'<'|1<<'>') != 0 || jsonDigit(p[0]) && m[0]&stop != 0) {
			return true
		}
		if m[0]&quote != 0 && (m[0]&stop != 0 || m[0]&comment == comment) && (isASCIIAlphaByte(p[0]) || p[0] == '\\' || m[0]&(1<<';') != 0) {
			return true
		}
		if len(p) < 7 {
			return false
		}
		if jsonDigit(p[0]) && m[0]&(1<<'\r') != 0 && m[0]&(1<<'='|1<<'<'|1<<'>') != 0 {
			return true
		}
		if (p[0]|32 == 'u' || jsonDigit(p[0])) && (m[0]&comment == comment || m[0]&(1<<'\n'|1<<'\r') != 0 ||
			c.Track() == ragel.TrackDecoded && c.Stats().CommentHits > 0) {
			return true
		}
		if len(p) >= 10 && (jsonDigit(p[0]) || p[0] == '(') && (m[0]&(1<<';') != 0 || m[0]&gap != 0 && m[1]&initial != 0) {
			return true
		}
		return (m[0]&gap != 0 || m[0]&comment == comment) && m[1]&initial != 0 &&
			(m[0]&quote != 0 || jsonDigit(p[0]) && m[0]&stop != 0) &&
			(p[0] == '\'' || p[0] == '"' || jsonDigit(p[0]))
	}
	// The rune reader below owns the supported alphabet. A second
	// list of UTF-8 lead bytes excluded valid mathematical letters
	// before the reader could classify them.
	switch p[0] | 32 {
	case 's', 'u', 'd', 'i', 'o', 'a', 'x':
		return true
	}
	return p[0] >= 0x80 || p[0] == '\'' || p[0] == '"' || p[0] == '\\' || p[0] == '(' || jsonDigit(p[0])
}

// These whole words govern admission of altered identifiers. A folded
// view is local to the proof and cannot replace a raw or decoded track.
var alteredSyntaxWords = [...]string{"select", "union", "from", "where", "and", "or", "xor", "order", "by", "group", "limit", "offset", "set", "delete", "drop", "table", "database", "insert", "into", "values", "sleep", "waitfor", "case", "when", "then", "else", "end"}

func foldSQLSyntax(p []byte, buf *[maxNumericView]byte) int {
	return foldScalarSyntax(p, buf, true)
}

// A folded view can establish a complete typed operation, never a
// negative decision. SQL additionally needs a changed syntax token.
func foldScalarSyntax(p []byte, buf *[maxNumericView]byte, sql bool) int {
	return projectScalarSyntax(p, buf, sql, nil)
}

// Projection events are provisional until this returns a nonzero length.
// Keep the admission decision local, including the stricter word condition.
func projectScalarSyntax(p []byte, buf *[maxNumericView]byte, sql bool, projection *ragel.FoldProjection) int {
	// A complete over-budget input used to leave the destination intact.
	if len(p) > len(buf) {
		return 0
	}
	plan := scalarFoldPlan
	if sql {
		plan = sqlFoldPlan
	}
	r := plan.Apply(buf[:], p, projection)
	if r.Status != 0 || !r.Changed {
		return 0
	}
	if sql && !r.ChangedBreak && r.ChangedWords == 0 && r.Tags&syntaxQuoteGap == 0 {
		return 0
	}
	return r.Bytes
}

func (d *docContextTrackState) sqlFragment(c *ragel.ActionCtx) {
	if !sqlFragmentCandidate(c) {
		return
	}
	p := c.TrackBytes()
	if len(p) > maxNumericView {
		// An identifier can be long. Keep the SQL suffix bounded and
		// require an uninterrupted prefix on this same track.
		head, ok := sqlCommentEdge(p)
		if !ok {
			return
		}
		i := 0
		for i < len(head) && sqlNameByte(head[i]) {
			i++
		}
		if i >= len(head) || len(p)-i > maxNumericView || head[i] != '\'' && head[i] != '"' {
			return
		}
		p = p[i:]
	}
	mask := &c.Stats().RawByteMask
	if c.Track() == ragel.TrackDecoded {
		mask = &c.Stats().NormByteMask
	}
	if mask[2]|mask[3] == 0 {
		if jsonDigit(p[0]) && mask[0]&(1<<'\r') != 0 && carriageReturnPredicate(p) {
			c.SetFlag(d.spec.flags.numericPredicate)
			return
		}
		if splitProjection(p) {
			c.SetFlag(d.spec.flags.sqlFragment)
			return
		}
		lead := sqlOperationLead(p)
		if lead && (interruptedValue(p) || mixedQuery(p) || (!isASCIIAlphaByte(p[0]) || (p[0]|32) == 'e' || (p[0]|32) == 'c') && interruptedSQL.Match(p)) {
			c.SetFlag(d.spec.flags.sqlFragment)
			return
		}
		// A terminated quote or predicate has a decision role but does
		// not imply a SELECT/FROM relation in the lexical embedding.
		if ok, encoded := interruptedClause(p); ok {
			c.SetFlag(d.spec.flags.interruptedClause)
			if encoded {
				c.SetFlag(d.spec.flags.encodedPredicate)
			}
			return
		}
		// The normalized track may collapse delimiters or remove formatting.
		// Materialize its case-preserving transfer only once for both checks.
		st := c.Stats()
		if c.Track() != ragel.TrackDecoded || st.URLEncBytes == 0 || len(c.RawInput()) > 3*maxNumericView {
			return
		}
		checkSplit := lead && (st.CommentHits != 0 || (p[0]|32) == 's')
		if !checkSplit && st.EvasionUnicodeHits == 0 {
			return
		}
		var field [maxNumericView]byte
		n, _, complete := decodePercentIntoMasked(c.RawInput(), field[:])
		if !complete {
			return
		}
		if checkSplit && interruptedTransport(field[:n]) {
			c.SetFlag(d.spec.flags.sqlFragment)
			return
		}
		if st.EvasionUnicodeHits == 0 {
			return
		}
		p = field[:n]
	}
	switch foldedSQLRole(p) {
	case predicateSQLRole:
		c.SetFlag(d.spec.flags.numericPredicate)
	case ordinalSQLRole:
		c.SetFlag(d.spec.flags.numericOrdinals)
	case fragmentSQLRole:
		c.SetFlag(d.spec.flags.sqlFragment)
	default:
		return
	}
	c.SetFlag(d.spec.flags.encodedPredicate)
}

func foldedSQLRole(p []byte) sqlTransportRole {
	var tmp [maxNumericView]byte
	n := foldSQLSyntax(p, &tmp)
	if n == 0 {
		return noSQLRole
	}
	return transportSQLRole(tmp[:n], true)
}
