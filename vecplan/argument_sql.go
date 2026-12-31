package vecplan

import "github.com/yaklang/minirehs/ragel"

func SQLArgument(s *ragel.OperandSummary) bool {
	q := eventRelations(s)
	if !q.inside(s) || s.Syntax.SQL.Status&syntaxBudget != 0 {
		return false
	}
	b := s.Syntax.SQL.Bindings
	switch q.at(0) {
	case argBoolean:
		// Reject a function in a sibling argument. The SQL reducer tags
		// comparisons at the point where their right-hand term closes.
		if !q.singleCall(s, 1, q.n) {
			return false
		}
		if b.ComparedSubqueries > 0 {
			for i := 3; i+4 < q.n; i++ {
				if (q.at(i) == '<' || q.at(i) == '>' || q.at(i) == '=') && q.is(i+1, '(', argSelect) {
					close := int(s.Tokens[i+1].Mate)
					if close > i+4 && q.singleCall(s, i+3, close-1) && b.NestedCalls > 0 {
						return true
					}
				}
			}
		}
		if b.ComparedConversions > 0 {
			return true
		}
		for i := 3; i+2 < q.n; i++ {
			if q.at(i) < argName || (q.at(i+1) != '<' && q.at(i+1) != '>' && q.at(i+1) != '=') || q.at(i+2) != argConvert {
				continue
			}
			inner := i + 4
			if q.at(inner) != argExtract || q.at(inner+1) != '(' || s.Tokens[inner+1].Mate == 0 {
				continue
			}
			if s.Tokens[inner+1].Parent == uint16(i+4) && int(s.Tokens[inner+1].Mate)+1 == int(s.Tokens[i+3].Mate) {
				return true
			}
		}
	case argSelect:
		if q.at(1) == argAggregate && q.at(2) == '(' {
			end := int(s.Tokens[2].Mate)
			if end > 3 && q.is(end, argFrom, argName, '.', argCatalog) && end+4 == q.n && b.QualifiedSources != 0 {
				return true
			}
		}
		for i := 1; i+6 < q.n; i++ {
			if !q.is(i, ';', argCopy, argName, argTo, '/') || !q.separated[i+4] || q.at(q.n-1) != ';' || !q.compact(i+5, q.n) {
				continue
			}
			for k := i + 5; k < q.n-1; k++ {
				if q.at(k) < argName && q.at(k) != '/' && q.at(k) != '.' && q.at(k) != '-' {
					return false
				}
			}
			return q.at(q.n-2) >= argName
		}
	}
	return q.Predicate(s.Syntax.SQL)
}

func (q *ArgumentRelations) codeUnit(s *ragel.OperandSummary, i int) bool {
	return q.is(i, argCode, '(', argNumber, ')') && int(s.Tokens[i+1].Mate) == i+4
}

// Require a comparison between a constructed scalar and a bound
// expression. Only descend through the first argument of a completed
// call. A sibling or unrelated trailing expression cannot supply it.
func ConstructedComparison(s *ragel.OperandSummary, status ragel.SyntaxStatus) bool {
	q := eventRelations(s)
	if !q.inside(s) || (s.Syntax.SQL.Status|status)&syntaxBudget != 0 || !q.is(0, argNumber, argBoolean) {
		return false
	}
	i, count := 2, 0
	for q.codeUnit(s, i) {
		count++
		i += 4
		if !q.is(i, '|', '|') || q.separated[i+1] {
			break
		}
		i += 2
	}
	if count < 3 || !q.is(i, '=') || !q.singleCall(s, i+1, q.n) {
		return false
	}
	i++
	depth := 0
	for ; depth < 8; depth++ {
		if q.at(i) == argCode {
			return depth >= 2 && q.codeUnit(s, i)
		}
		if q.at(i) < argName || q.at(i+1) != '(' {
			return false
		}
		end := int(s.Tokens[i+1].Mate)
		if end < i+4 || q.at(end-2) == ',' || q.at(i+2) == ',' {
			return false
		}
		i += 2
	}
	return false
}

// Projection operands are siblings only if their delimiter scopes agree.
// The result for the owner name is intentionally independent of the shape.
func ProjectionOperands(s *ragel.OperandSummary) (shape, owner bool) {
	q := eventRelations(s)
	if !q.inside(s) || !q.is(0, argNumber, argBoolean) || !q.singleCall(s, 2, q.n) || !q.is(4, argNumber, ',', argConcat) || !q.singleCall(s, 6, q.n-1) {
		return
	}
	i := 8
	for i+2 < q.n && s.Tokens[i].Hex && q.at(i+1) == ',' {
		i += 2
	}
	if i == 8 || i > 12 || !q.is(i, '(', argSelect, '(') || int(s.Tokens[i].Mate) != q.n-4 || int(s.Tokens[i+2].Mate) != q.n-5 || q.at(q.n-4) != ',' || !s.Tokens[q.n-3].Hex {
		return
	}
	k := i + 3
	if !q.singleCall(s, k, q.n-6) || !q.is(k+2, argNumber, '=', argNumber, ',') {
		return
	}
	for k += 6; k < q.n-7; k += 2 {
		if q.at(k) != argNumber {
			return
		}
		if k+1 == q.n-7 {
			return true, q.at(2) == argAccess
		}
		if q.at(k+1) != ',' {
			return
		}
	}
	return
}

func ProjectionReferences(s *ragel.OperandSummary, coordinates [4][2]int, parent ragel.SyntaxSummary) bool {
	if !s.Complete() || parent.Processed != s.Syntax.Processed || (parent.Status|parent.SQL.Status)&syntaxBudget != 0 {
		return false
	}
	j := 0
	for i := 0; i < s.Count && j < len(coordinates); i++ {
		t := s.Tokens[i]
		if int(t.Start) != coordinates[j][0] {
			continue
		}
		if int(t.End) != coordinates[j][1] || (j == 0 && t.Role != argAccess) || j > 0 && !t.Hex {
			return false
		}
		j++
	}
	return j == len(coordinates)
}

func ScalarInvocation(s *ragel.OperandSummary, trim ragel.TrackTrimStats, start, end, call, open int) bool {
	if end != open {
		return false
	}
	q := eventRelations(s)
	if !q.inside(s) || trim.TrimNewlines != 0 || trim.FirstNonWS != 0 || trim.LastNonWS+1 != int(s.Syntax.Processed) || q.n != 6 {
		return false
	}
	if !(q.at(0) == argNumber && s.Tokens[0].End <= 20 || q.quote(0)) || q.at(1) != argBoolean || !q.separated[1] || !q.separated[2] {
		return false
	}
	if start != int(s.Tokens[0].End) && !(start == 0 && q.quote(0)) {
		return false
	}
	return s.Tokens[2].Name && int(s.Tokens[2].Start) == call && q.is(3, '(', argNumber, ')') && int(s.Tokens[3].End) == open && q.compact(3, 6) && s.Tokens[4].End-s.Tokens[4].Start <= 20
}
