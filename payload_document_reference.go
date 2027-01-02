package secvec

import (
	"bytes"

	"unicode"
	"unicode/utf8"

	"github.com/yaklang/minirehs/ragel"
)

// Capture only relevant literal positions on the raw track. Losing even
// one position (including a ninth occurrence) disables disambiguation.
type documentCitations struct {
	at      [8]uint16
	n       uint8
	formats uint16
	query   earlierQuery
}

// The scanner retains the last completion. Save its predecessor before a
// new SELECT can replace it. One query can complete at both WHERE and
// ORDER BY, so neither the hit count nor literal starts count statements.
type earlierQuery struct {
	from, to, hits uint16
	overflow       bool
}

func (q *earlierQuery) observe(sc *ragel.Scratch, id ragel.ChainID, end int) {
	hits := sc.TrackUnfencedHits(ragel.TrackRaw, id)
	if q.overflow || hits == q.hits {
		return
	}
	a, z := sc.TrackUnfencedSpan(ragel.TrackRaw, id)
	if a < 0 || z <= a || int(z) > end || z > 65535 || q.hits != 0 && int32(q.from) != a {
		q.overflow = true
		return
	}
	q.from, q.to, q.hits = uint16(a), uint16(z), hits
}

func (m *docContextModule) documentCitations(b *ragel.Builder) {
	doc := m.spec.subs.docCtx
	record := func(c *ragel.ActionCtx) {
		if c.Track() != ragel.TrackRaw || c.InCodeFence() {
			return
		}
		d := &c.TrackState(doc).(*docContextTrackState).citations
		i := c.MatchStart()
		if int(d.n) >= len(d.at) || uint(i) > 65535 {
			d.n = uint8(len(d.at) + 1)
			return
		}
		d.at[d.n] = uint16(i)
		d.n++
	}
	b.OnMatch(b.GuardTrack(ragel.TrackMaskRaw, b.GuardNotInFence(b.Lit("$(which "))), record)
	b.OnMatch(b.GuardTrack(ragel.TrackMaskRaw, b.GuardNotInFence(b.LitI("case when "))), record)
	b.OnMatch(b.GuardTrack(ragel.TrackMaskRaw, b.GuardNotInFence(b.GuardChainUnfencedHit(m.spec.ids.sqlSelectFrom, b.LitI("select")))), func(c *ragel.ActionCtx) {
		if c.Track() == ragel.TrackRaw && !c.InCodeFence() {
			d := c.TrackState(doc).(*docContextTrackState)
			d.citations.query.observe(c.Scratch(), d.spec.ids.sqlSelectFrom, c.MatchStart())
		}
	})
	b.OnMatch(b.GuardTrack(ragel.TrackMaskRaw, b.GuardNotInFence(b.Lit("}}}\""))), func(c *ragel.ActionCtx) {
		if c.Track() != ragel.TrackRaw || c.InCodeFence() || !formatArgument(c.Lookbehind(40)) {
			return
		}
		d := &c.TrackState(doc).(*docContextTrackState).citations
		if d.formats < 65535 {
			d.formats++
		}
	})
}

// Formatting tables often emit a TeX command or a sub/superscript
// followed by a braced positional argument. Check the complete quoted
// atom ending in the observed three closing braces and closing quote.
func formatArgument(prefix []byte) bool {
	prefix = bytes.TrimSuffix(prefix, []byte("}"))
	n := len(prefix)
	if n < 6 || !jsonDigit(prefix[n-1]) || string(prefix[n-4:n-1]) != "{{{" {
		return false
	}
	head := prefix[:n-4]
	if head[len(head)-2] == '"' && (head[len(head)-1] == '_' || head[len(head)-1] == '^') {
		return true
	}
	i := len(head)
	for i > 0 && isASCIIAlphaByte(head[i-1]) {
		i--
	}
	return i < len(head) && i >= 3 && string(head[i-3:i]) == `"\\`
}

const (
	docRefToolLookup = iota
	docRefBold
	docRefBullet
	docRefBoldTick
)

var docRefDelimPlan = func() *ragel.BytePatternPlan {
	p, err := ragel.CompileBytePatternPlan(ragel.BytePatternSpec{
		Patterns: []ragel.BytePattern{
			{ID: docRefToolLookup, Text: "$(which "},
			{ID: docRefBold, Text: "**"},
			{ID: docRefBullet, Text: "- "},
			{ID: docRefBoldTick, Text: "**`"},
		},
	})
	if err != nil {
		panic(err)
	}
	return p
}()

func plainCaption(b []byte) bool {
	letter := false
	for len(b) > 0 {
		c, n := utf8.DecodeRune(b)
		if unicode.IsLetter(c) {
			letter = true
		} else if c != ' ' && c != ':' && c != '：' {
			return false
		}
		b = b[n:]
	}
	return letter
}

func (q earlierQuery) references(b []byte, keyword, query payloadSpan) bool {
	if q.overflow {
		return false
	}
	pair := q.hits != 0 && int(q.from) != query.from
	if pair {
		prev := payloadSpan{query.id, int(q.from), int(q.to)}
		if prev.to >= query.from || query.from-prev.to <= 128 && bytes.IndexByte(b[prev.to:query.from], '\n') < 0 {
			return false
		}
		if keyword.to+1 == prev.from {
			prev, query = query, prev
		}
		if !separateRead(b, prev) {
			return false
		}
	}
	if !httpEqualFold(b[keyword.from:keyword.to], "case when ") || keyword.to+1 != query.from || b[keyword.to] != '(' ||
		!httpHasSuffixFold(b[query.from:query.to], "where ") || bytes.IndexAny(b[query.from:query.to], "\r\n`") >= 0 {
		return false
	}
	label, rest := queryLine(b, keyword.from, query.to)
	// A single example can include a separately quoted column label.
	// Do not extend that interpretation to another statement.
	if pair {
		oddTicks := false
		for _, c := range label {
			if c == '`' {
				oddTicks = !oddTicks
			}
		}
		if !oddTicks {
			return false
		}
	}
	return docRefDelimPlan.MatchPrefix(label)&(1<<docRefBold) != 0 && docRefDelimPlan.Scan(label)&(1<<docRefBoldTick) != 0 &&
		len(rest) > 0 && bytes.IndexByte(rest, '`') == len(rest)-1
}

// An independent read must have its own closed caption or a complete,
// standalone projection with a numeric filter. No prefix, operator or
// trailing statement can borrow the example's caption.
func separateRead(b []byte, q payloadSpan) bool {
	label, rest := queryLine(b, q.from, q.to)
	body := b[q.from:q.to]
	if label == nil || rest == nil || bytes.IndexAny(body, "\r\n`") >= 0 {
		return false
	}
	if len(label) > 0 {
		return len(label) >= 6 && docRefDelimPlan.MatchPrefix(label)&(1<<docRefBold) != 0 && docRefDelimPlan.MatchSuffix(label)&(1<<docRefBoldTick) != 0 &&
			plainCaption(label[2:len(label)-3]) && len(rest) > 0 && rest[len(rest)-1] == '`'
	}
	if !httpHasPrefixFold(body, "select ") || !httpHasSuffixFold(body, " where ") || len(body) <= len("select  where ") {
		return false
	}
	col, tail, _ := bytes.Cut(body[len("select "):len(body)-len(" where ")], []byte(" "))
	key, value, _ := bytes.Cut(rest, []byte("="))
	if !httpHasPrefixFold(tail, "from ") || !readIdentifier(col) || !readIdentifier(tail[len("from "):]) ||
		!readIdentifier(key) || len(value) == 0 || len(value) > 9 {
		return false
	}
	for _, c := range value {
		if !jsonDigit(c) {
			return false
		}
	}
	return true
}

func readIdentifier(b []byte) bool {
	for i, c := range b {
		if !isASCIIAlphaByte(c) && c != '_' && (i == 0 || !jsonDigit(c)) {
			return false
		}
	}
	return len(b) > 0 && len(b) <= 63
}

func queryLine(b []byte, from, to int) (label, rest []byte) {
	label = b[max(0, from-64):from]
	if i := bytes.LastIndexByte(label, '\n'); i >= 0 {
		label = label[i+1:]
	} else if len(label) != from {
		return nil, nil
	}
	rest = b[to:min(len(b), to+128)]
	if i := bytes.IndexByte(rest, '\n'); i >= 0 {
		rest = rest[:i]
	} else if to+len(rest) != len(b) {
		return nil, nil
	}
	return label, bytes.TrimSuffix(rest, []byte{'\r'})
}
