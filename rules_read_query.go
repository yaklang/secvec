package secvec

import "github.com/yaklang/minirehs/ragel"

const readTablePrefix = "select * from "

// A narrow grammar for a standalone report query. The general SQL evidence
// remains intact. ScreenInto can consult this register on the same track
// when the only evidence was lexical. No expression, function, quoted
// literal, comment, subquery or additional statement is in this grammar.
const (
	reportScalar int32 = iota + 1
	reportKey
	reportFilename
)

func (m *docContextModule) reportQueries(b *ragel.Builder) {
	// Useful only with an operator-provided table catalog. It cannot
	// satisfy the generic report grammar below.
	f := b.Flag("read_table_prefix")
	m.spec.flags.readTablePrefix = f
	b.PrefixFlag(ragel.PrefixSOI, true, f, readTablePrefix)
	result := b.Reg("report_query")
	m.spec.regs.reportQuery = result
	id := b.RegisterTrackState("report_query", false, func() ragel.TrackState {
		return &reportQueryState{result: result}
	})
	b.OnPrefix(ragel.PrefixTrimSOI, true, func(c *ragel.ActionCtx) {
		buf := c.TrackBytes()
		if len(buf) > 512 {
			return
		}
		var q reportQueryState
		q.Reset()
		for i := c.MatchEnd(); i < len(buf); i++ {
			if !q.stepByte(buf[i]) {
				return
			}
		}
		if c.Track() != ragel.TrackDecoded {
			if q.n > 0 {
				q.token()
			}
			if q.complete() || q.phase == reportEnd {
				c.SetReg(result, q.kind)
			}
			return
		}
		c.EnterSubMachine(id)
	}, "select ")
}

type reportPhase uint8

const (
	reportColumn reportPhase = iota
	reportAfterColumn
	reportTable
	reportWhere
	reportPredicate
	reportEquals
	reportConstant
	reportOrder
	reportBy
	reportSort
	reportDirection
	reportDone
	reportLimit
	reportLimited
	reportAssignment
	reportExtension
	reportEnd
	reportBad
)

type reportQueryState struct {
	result  ragel.RegID
	phase   reportPhase
	kind    int32
	n       int
	numeric bool
	word    [63]byte
}

func (q *reportQueryState) Reset() {
	q.phase, q.kind, q.n = reportColumn, reportScalar, 0
}

func (q *reportQueryState) Step(c *ragel.ActionCtx, b byte) bool {
	if c.MatchStart() >= 512 {
		q.phase = reportBad
		return false
	}
	return q.stepByte(b)
}

func (q *reportQueryState) stepByte(b byte) bool {
	if b >= 'A' && b <= 'Z' {
		b += 'a' - 'A'
	}
	if b >= 'a' && b <= 'z' || b >= '0' && b <= '9' || b == '_' {
		if q.n == len(q.word) {
			q.phase = reportBad
			return false
		}
		q.numeric = (q.n == 0 || q.numeric) && b >= '0' && b <= '9'
		q.word[q.n] = b
		q.n++
		return true
	}
	if q.n > 0 {
		q.token()
	}
	switch {
	case b == ' ':
	case b == ',' && q.phase == reportAfterColumn:
		q.phase = reportColumn
	case b == '=' && q.phase == reportEquals:
		q.phase = reportConstant
	case b == ',' && (q.phase == reportDirection || q.phase == reportDone):
		q.phase = reportSort
	case b == '=' && q.complete():
		q.kind, q.phase = reportKey, reportAssignment
	case b == '.' && q.complete():
		q.kind, q.phase = reportFilename, reportExtension
	default:
		q.phase = reportBad
	}
	return q.phase != reportBad
}

func (q *reportQueryState) complete() bool {
	return q.phase == reportDone || q.phase == reportDirection || q.phase == reportLimited
}

// The grammar requires both a typed filter and a named sorting key.
// Only identifiers can appear to the left of an equality. Comparisons
// between two constants, OR, wildcards and numeric sort indices fail.
func (q *reportQueryState) token() {
	word := q.word[:q.n]
	q.n = 0
	phase := q.phase
	q.phase = reportBad
	switch phase {
	case reportColumn, reportTable, reportPredicate, reportSort:
		if word[0] < 'a' || word[0] > 'z' {
			return
		}
		switch string(word) {
		case "select", "insert", "into", "update", "delete", "drop", "from", "where", "union", "or", "and", "not", "true", "false", "null", "group", "by", "order", "having", "limit", "case", "when", "end", "as", "asc", "desc":
			return
		}
		q.phase = phase + 1 // identifier phases immediately precede their successors
	case reportAfterColumn:
		if string(word) == "from" {
			q.phase = reportTable
		}
	case reportWhere:
		if string(word) == "where" {
			q.phase = reportPredicate
		}
	case reportConstant:
		if string(word) == "true" || string(word) == "false" || q.numeric && len(word) <= 9 {
			q.phase = reportOrder
		}
	case reportOrder:
		switch string(word) {
		case "order":
			q.phase = reportBy
		case "and":
			q.phase = reportPredicate
		}
	case reportBy:
		if string(word) == "by" {
			q.phase = reportSort
		}
	case reportDirection, reportDone:
		if phase == reportDirection && (string(word) == "desc" || string(word) == "asc") {
			q.phase = reportDone
		} else if string(word) == "limit" {
			q.phase = reportLimit
		}
	case reportLimit:
		if q.numeric && len(word) <= 6 {
			q.phase = reportLimited
		}
	case reportAssignment:
		// A name/value lane may carry a boolean selection after the name.
		switch string(word) {
		case "0", "1", "true", "false", "on", "off", "yes", "no":
			q.phase = reportEnd
		}
	case reportExtension:
		switch string(word) {
		case "txt", "sql", "md", "csv":
			q.phase = reportEnd
		}
	}
}

func (q *reportQueryState) OnEOF(c *ragel.ActionCtx) {
	if q.n > 0 {
		q.token()
	}
	if q.complete() || q.phase == reportEnd {
		c.SetReg(q.result, q.kind)
	}
}
