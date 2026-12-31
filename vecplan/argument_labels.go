package vecplan

import "github.com/yaklang/minirehs/ragel"

// LabelEvidence refers only to the selected view. The span ends immediately
// after the assignment operator, never after the following scalar.
type LabelEvidence struct {
	List, Localized, Event bool
	Count, End             int
	Start, EqualEnd        int
}

func labelList(s *ragel.OperandSummary, q *ArgumentRelations) int {
	if !q.is(0, '"', '[') || !q.is(q.n-2, ']', '"') || !q.compact(0, q.n) {
		return 0
	}
	count := 0
	for i := 2; i < q.n-2; {
		if i+5 > q.n-2 || !q.is(i, '\\', '"') || !s.Tokens[i+2].Identifier || !q.is(i+3, '\\', '"') {
			return 0
		}
		count++
		i += 5
		if i == q.n-2 {
			return count
		}
		if q.at(i) != ',' {
			return 0
		}
		i++
	}
	return 0
}

// The syntax lexer's code-unit observation includes the first four hex
// digits even if another letter follows. Only a complete adjacent escape
// for a non-ASCII letter is a localized word constituent.
func localizedLabels(s *ragel.OperandSummary, q *ArgumentRelations) int {
	if !q.is(0, '[', '{') || !q.is(q.n-2, '}', ']') {
		return 0
	}
	var seen [ragel.MaxOperandEvents]uint64
	count := 0
	for i := 2; i < q.n-2; {
		if i+7 > q.n-2 || q.at(i) != '"' || !q.is(i+2, '"', ':', '"') || !q.compact(i, i+5) {
			return 0
		}
		key := s.Tokens[i+1].WordID
		if key == 0 {
			return 0
		}
		for _, v := range seen[:count] {
			if v == key {
				return 0
			}
		}
		seen[count] = key
		count++
		i += 5
		start := i
		for i < q.n-2 && q.at(i) != '"' {
			a := s.Tokens[i]
			switch {
			case a.Identifier:
			case a.Role == '\\' && i+1 < q.n-2:
				i++
				u := s.Tokens[i]
				if a.End != u.Start || !u.HasUnit || u.Unit < 128 || !ragel.LetterUnit(u.Unit) {
					return 0
				}
			case a.Role == '-' && i > start && i+1 < q.n-2 && s.Tokens[i+1].Identifier:
			default:
				return 0
			}
			i++
		}
		if i == start || q.at(i) != '"' {
			return 0
		}
		i++
		if i == q.n-2 {
			return count
		}
		if q.at(i) != ',' {
			return 0
		}
		i++
	}
	return 0
}

func eventLabels(s *ragel.OperandSummary, q *ArgumentRelations) (v LabelEvidence) {
	if !q.is(0, '{') || q.at(q.n-1) != '}' {
		return
	}
	keys := [ragel.MaxOperandEvents]uint64{}
	for i := 1; i < q.n-1; {
		if i+6 > q.n-1 || q.at(i) != '"' || !q.is(i+2, '"', ':') || !q.compact(i, i+3) {
			return LabelEvidence{}
		}
		key := s.Tokens[i+1].WordID
		if key == 0 {
			return LabelEvidence{}
		}
		for _, k := range keys[:v.Count] {
			if k == key {
				return LabelEvidence{}
			}
		}
		keys[v.Count] = key
		v.Count++
		i += 4
		if q.at(i) == '[' {
			end := int(s.Tokens[i].Mate)
			if end <= i+1 || end >= q.n {
				return LabelEvidence{}
			}
			for k := i + 1; k < end-1; k++ {
				if q.at(k) == '=' || q.at(k) == '\\' || q.at(k) == '{' || q.at(k) == '[' {
					return LabelEvidence{}
				}
			}
			i = end
		} else {
			if q.at(i) != '"' {
				return LabelEvidence{}
			}
			i++
			start := i
			for i < q.n-1 && q.at(i) != '"' {
				if !s.Tokens[i].Identifier && q.at(i) != '=' {
					return LabelEvidence{}
				}
				i++
			}
			if i == start || q.at(i) != '"' || !q.compact(start-1, i+1) {
				return LabelEvidence{}
			}
			if i-start == 3 && q.at(start+1) == '=' {
				rhs := s.Tokens[start+2]
				if !s.Tokens[start].Identifier || !(rhs.ShortWord || rhs.Number && rhs.End-rhs.Start <= 10) || v.EqualEnd != 0 {
					return LabelEvidence{}
				}
				v.Start, v.EqualEnd = int(s.Tokens[start].Start), int(s.Tokens[start+1].End)
			} else if i-start != 1 || !s.Tokens[start].Identifier {
				return LabelEvidence{}
			}
			i++
		}
		if i == q.n-1 {
			v.Event = v.EqualEnd != 0 && v.Count >= 2
			return
		}
		if q.at(i) != ',' {
			return LabelEvidence{}
		}
		i++
	}
	return LabelEvidence{}
}

// LabelRelations consumes bounded lexical events; no source spelling or
// decoder is available. A top-level quoted list has a separate inner
// grammar and is not an object in the document grammar.
func LabelRelations(s *ragel.OperandSummary, wireSize, budget int) (v LabelEvidence) {
	if wireSize > budget || wireSize < 0 || s.Syntax.Tabs != 0 || s.Syntax.Newlines != 0 {
		return
	}
	q := eventRelations(s)
	if !q.inside(s) {
		return
	}
	switch q.at(0) {
	case '"':
		v.Count = labelList(s, &q)
		v.List = v.Count > 0
	case '[':
		if s.Syntax.JSON.Status != ragel.SyntaxComplete {
			return
		}
		v.Count = localizedLabels(s, &q)
		v.Localized = v.Count > 0
	case '{':
		if s.Syntax.JSON.Status != ragel.SyntaxComplete {
			return
		}
		v = eventLabels(s, &q)
	}
	if v.List || v.Localized || v.Event {
		v.End = int(s.Syntax.Processed)
	}
	return
}
