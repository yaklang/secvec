package secvec

import "github.com/yaklang/minirehs/ragel"

// A typed GraphQL variable declaration can look exactly like a document
// database operator. Prove that it is the declaration, then check every
// reference in a closed selection. A query without arguments or
// variables has a separate, non-offset result for the payload reader.
func (m *docContextModule) graphQueries(b *ragel.Builder) {
	pos := b.Reg("graph_variable")
	m.spec.regs.graphVariable = pos
	id := b.RegisterTrackState("graph_query", false, func() ragel.TrackState {
		return &graphQuery{pos: pos}
	})
	b.OnPrefixTrackGuarded(ragel.PrefixSOI, ragel.TrackMaskAll, false, ragel.PrefixGuard{MaxLen: 2048}, func(c *ragel.ActionCtx) {
		c.EnterSubMachine(id)
	}, "query ", "query\t", "query\n")
}

const graphSelectionOnly int32 = -1

type graphQuery struct {
	pos                         ragel.RegID
	phase, depth, n             int
	start, size                 int
	used, escape, selectionOnly bool
	name                        [64]byte
}

// Positive tokens below 128 represent required punctuation.
const (
	graphBad = 128 + iota
	graphOperation
	graphVariable
	graphType
	graphNullable
	graphField
	graphAfterField
	graphArgument
	graphReference
	graphUsed
	graphClosed
	graphEnd
)

func (q *graphQuery) Reset() { *q = graphQuery{pos: q.pos, phase: graphOperation} }

func (q *graphQuery) Step(c *ragel.ActionCtx, b byte) bool {
	if c.MatchStart() >= 2048 || !q.consume(c, b) {
		q.phase = graphBad
		return false
	}
	return true
}

func (q *graphQuery) consume(c *ragel.ActionCtx, b byte) bool {
	// JSON string whitespace is still escaped on the raw lane.
	if q.escape {
		q.escape = false
		return b == 'r' || b == 'n' || b == 't'
	}
	if isASCIIAlphaByte(b) || b == '_' || q.n > 0 && jsonDigit(b) {
		if q.n >= 64 || q.n == 1 && b == '_' && c.PrevByte() == '_' {
			return false
		}
		if q.phase == graphReference && (q.n >= q.size || q.name[q.n] != b) {
			return false
		}
		if q.phase == graphVariable {
			if q.n == 0 {
				q.start = c.MatchStart()
			}
			q.name[q.n] = b
		}
		q.n++
		return true
	}
	if q.n > 0 {
		switch q.phase {
		case graphOperation:
			q.phase = '('
		case graphVariable:
			q.size, q.phase = q.n, ':'
		case graphType:
			q.phase = graphNullable
		case graphField, graphAfterField, graphUsed, graphClosed:
			q.phase = graphAfterField
		case graphArgument:
			q.phase = ':'
		case graphReference:
			if q.n != q.size {
				return false
			}
			q.phase, q.used = ')', true
		default:
			return false
		}
		q.n = 0
	}
	if b == ' ' || b == '\t' || b == '\n' || b == '\r' || b == '\\' {
		q.escape = b == '\\'
		return true
	}
	switch b {
	case '(':
		if q.selectionOnly {
			return false
		}
		switch q.phase {
		case '(':
			q.phase = '$'
		case graphAfterField:
			q.phase = graphArgument
		default:
			return false
		}
	case '$':
		if q.phase != '$' {
			return false
		}
		if q.depth == 0 {
			q.phase = graphVariable
		} else {
			q.phase = graphReference
		}
	case ':':
		if q.phase != ':' {
			return false
		}
		if q.depth == 0 {
			q.phase = graphType
		} else {
			q.phase = '$'
		}
	case '!':
		if q.phase != graphNullable {
			return false
		}
		q.phase = ')'
	case ')':
		if q.phase != ')' && q.phase != graphNullable {
			return false
		}
		if q.depth == 0 {
			q.phase = '{'
		} else {
			q.phase = graphUsed
		}
	case '{':
		if q.depth == 0 && (q.phase == graphOperation || q.phase == '(') {
			q.phase, q.selectionOnly = '{', true
		}
		if q.depth == 16 || q.phase != '{' && q.phase != graphAfterField && q.phase != graphUsed {
			return false
		}
		q.depth++
		q.phase = graphField
	case '}':
		if q.depth == 0 || q.phase != graphAfterField && q.phase != graphUsed && q.phase != graphClosed {
			return false
		}
		q.depth--
		q.phase = graphClosed
		if q.depth == 0 {
			q.phase = graphEnd
		}
	default:
		return false
	}
	return true
}

func (q *graphQuery) OnEOF(c *ragel.ActionCtx) {
	if q.phase != graphEnd || q.n != 0 || q.escape {
		return
	}
	if q.selectionOnly {
		c.SetReg(q.pos, graphSelectionOnly)
	} else if q.used {
		// One plus the offset of the declaration's dollar sign.
		c.SetReg(q.pos, int32(q.start))
	}
}
