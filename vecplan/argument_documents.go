package vecplan

import (
	"strings"

	"github.com/yaklang/minirehs/ragel"
)

// These roles apply only to closed document contexts. They cannot veto an
// alert in a different field or establish the safety of an executable query.
const (
	docSelect ragel.Role = 256 + iota
	docSource
	docWhere
	docLimit
	docAs
	docAnd
	docJSON
	docInsert
	docInto
	docValues
	docExplain
	docAnalyze
	docSink
	docSensitive
	docLogger
	docStatement
	docQuery
	docDirectory
	docFilter
	docExample
	docAttribute
	docMembership
	docClass
)

func ArgumentDocument(directory bool) (*ragel.OperandSummaryPlan, error) {
	names := map[string]ragel.Role{}
	add := func(id ragel.Role, words string) {
		for _, s := range strings.Fields(words) {
			names[s] = id
		}
	}
	lang := ragel.SyntaxSQL
	if directory {
		lang = ragel.SyntaxTokens
		add(docDirectory, "ldap")
		add(docFilter, "filter")
		add(docExample, "example")
		add(docAttribute, "cn sn uid ou dc mail displayname givenname department")
		add(docMembership, "memberof")
		add(docClass, "objectclass")
	} else {
		add(docSelect, "select")
		add(docSource, "from")
		add(docWhere, "where")
		add(docLimit, "limit")
		add(docAs, "as")
		add(docAnd, "and")
		add(docJSON, "json_value")
		add(docInsert, "insert")
		add(docInto, "into")
		add(docValues, "values")
		add(docExplain, "explain")
		add(docAnalyze, "analyze")
		add(docLogger, "hibernate")
		add(docStatement, "sql")
		add(docQuery, "query")
		add(docSink, "log logs event events audit metrics")
		add(docSensitive, "password passwd pwd secret token credential credentials roles privileges permissions")
	}
	return ragel.CompileOperandSummary(ragel.OperandSummarySpec{
		Syntax: ragel.SyntaxOptions{Languages: lang}, Names: names, Name: argName, Number: argNumber,
		NameSeparator: '_', BlockComments: true,
	})
}

type QueryRecordEvidence struct {
	Enclosed, Parameterized, Write, Complete bool
}

func (r QueryRecordEvidence) Verified(guarded bool) bool {
	return r.Complete && (guarded || r.Parameterized && !r.Enclosed && !r.Write)
}

// These predicates use already classified atoms and relation boundaries.
// They never consult input or invoke an independent matcher.
func columnEnd(t []ragel.OperandAtom, i int) int {
	if i >= len(t) || !t[i].ASCIIName || t[i].Role != argName {
		return i
	}
	if i+2 < len(t) && t[i+1].Role == '.' && t[i+2].ASCIIName && t[i+2].Role == argName && t[i].End == t[i+1].Start && t[i+1].End == t[i+2].Start {
		return i + 3
	}
	return i + 1
}

func closedValue(t []ragel.OperandAtom, i int, quotedOnly bool) int {
	if i >= len(t) {
		return i
	}
	if !quotedOnly && (t[i].Role == '?' || t[i].Number) {
		return i + 1
	}
	if t[i].Role != '\'' {
		return i
	}
	for j := i + 1; j < len(t); j++ {
		if t[j].Role == '\'' {
			if j == i+1 {
				return i
			}
			return j + 1
		}
		if t[j].Identifier {
			continue
		}
		if t[j].Role != '.' || j <= i+1 || !t[j-1].Identifier || j+1 >= len(t) || !t[j+1].Identifier {
			return i
		}
	}
	return i
}

func closedWrite(t []ragel.OperandAtom) bool {
	if len(t) < 10 || t[1].Role != docInto || (t[2].Role != docSink && t[2].TailRole != docSink) || t[3].Role != '(' {
		return false
	}
	cols := int(t[3].Mate)
	if cols < 6 || cols+4 >= len(t) || t[cols].Role != docValues || t[cols+1].Role != '(' || int(t[cols+1].Mate) != len(t) {
		return false
	}
	val := cols + 2
	for i := 4; i < cols-1; i += 2 {
		if t[i].Role != argName || !t[i].ASCIIName || t[i].TailRole == docSensitive {
			return false
		}
		next := closedValue(t, val, true)
		if next == val || next >= len(t) {
			return false
		}
		if i+1 == cols-1 {
			return next == len(t)-1
		}
		if t[i+1].Role != ',' || t[next].Role != ',' {
			return false
		}
		val = next + 1
	}
	return false
}

func QueryRecord(s *ragel.OperandSummary) (r QueryRecordEvidence) {
	q := eventRelations(s)
	if !q.inside(s) || s.Syntax.Newlines > 0 {
		return
	}
	end := q.n
	i := 0
	switch {
	case q.is(0, docLogger, ':'):
		i = 2
		r.Enclosed = true
	case q.is(0, '[', docStatement, ']'):
		i = 3
		r.Enclosed = true
	case q.is(0, '{', '"', docQuery, '"', ':', '"') && q.is(end-2, '"', '}'):
		i = 6
		end -= 2
		r.Enclosed = true
	}
	if q.at(end-1) == ';' {
		end--
	}
	if end <= i {
		return
	}
	t := s.Tokens[:end]
	if i == 0 && q.at(0) == docInsert {
		r.Write = true
		r.Complete = closedWrite(t)
		return
	}
	explained := q.is(i, docExplain, docAnalyze)
	if explained {
		i += 2
	}
	if q.at(i) != docSelect {
		return
	}
	i++
	jsonField := false
	for i < end {
		switch {
		case q.at(i) == '*':
			i++
		case q.is(i, docJSON, '(', argName, ',', '\'', '$', '.', argName, '\'', ')') && q.compact(i+5, i+9):
			i += 10
			jsonField = true
		default:
			next := columnEnd(t, i)
			if next == i {
				return
			}
			i = next
		}
		if q.is(i, docAs, argName) {
			i += 2
		}
		if q.at(i) != ',' {
			break
		}
		i++
	}
	if !q.is(i, docSource, argName) {
		return
	}
	i += 2
	if q.at(i) == argName {
		i++
	}
	if q.at(i) != docWhere {
		return
	}
	i++
	terms := 0
	for i < end {
		op := columnEnd(t, i)
		if op == i || op >= end || (t[op].Role != '=' && t[op].Role != '>' && t[op].Role != '<') {
			return
		}
		j := closedValue(t, op+1, false)
		if j == op+1 {
			return
		}
		if q.at(op+1) == '?' {
			r.Parameterized = true
		}
		i = j
		terms++
		if q.at(i) != docAnd {
			break
		}
		i++
		if i >= end {
			return
		}
	}
	limit := i < end && q.is(i, docLimit, argNumber)
	if limit {
		i += 2
	}
	// A logger marker alone does not establish a prepared statement.
	r.Complete = i == end && terms > 0 && (q.at(0) != docLogger || r.Parameterized) &&
		(r.Enclosed || r.Parameterized || terms > 1 || limit || explained || jsonField)
	return
}

func directoryTerm(s *ragel.OperandSummary, i, end, depth int) (attribute uint64, ok bool) {
	if depth > 6 || i < 0 || i+4 >= end || end > s.Count {
		return
	}
	t := s.Tokens[:end]
	if t[i].Role != '(' || int(t[i].Mate) != end {
		return
	}
	typ := t[i+1].Role
	if typ == '!' || typ == '|' || typ == '&' {
		items := 0
		for j := i + 2; j < end-1; {
			close := int(t[j].Mate)
			if close <= j || close >= end {
				return 0, false
			}
			child, valid := directoryTerm(s, j, close, depth+1)
			if !valid || items >= 20 {
				return 0, false
			}
			if typ == '|' && (child == 0 || items > 0 && child != attribute) {
				return 0, false
			}
			if typ == '!' && t[j+1].Role != docAttribute {
				return 0, false
			}
			items++
			attribute = child
			j = close
		}
		return 0, (typ == '!' && items == 1) || (typ != '!' && items >= 2)
	}
	if typ != docAttribute && typ != docMembership && typ != docClass || t[i+2].Role != '=' {
		return
	}
	if typ == docMembership {
		for j := i + 3; j < end-1; j += 4 {
			if j+2 >= end-1 || t[j].Role != docAttribute || t[j+1].Role != '=' || !t[j+2].Identifier {
				return
			}
			if j+3 == end-1 {
				return t[i+1].WordID, true
			}
			if t[j+3].Role != ',' {
				return
			}
		}
		return
	}
	for j := i + 3; j < end-1; j++ {
		if !t[j].Identifier {
			return
		}
	}
	return t[i+1].WordID, true
}

func DirectoryRecord(s *ragel.OperandSummary) bool {
	q := eventRelations(s)
	if !q.inside(s) || s.Syntax.Newlines != 0 {
		return false
	}
	start := 0
	if q.is(0, docDirectory, docFilter, docExample, ':') {
		start = 4
	}
	_, ok := directoryTerm(s, start, q.n, 1)
	return ok
}
