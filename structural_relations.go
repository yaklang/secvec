package secvec

import "github.com/yaklang/minirehs/ragel"

// SQLRelationProjection samples comparisons from one explicit field view.
// Linked evidence has priority over isolated tests, then scoped over
// unscoped tests. Counts in TrackStructure.SQL.Pairs cover the entire
// observed track. Omitted counts both parser and projection evictions.
// A lexical comparison does not establish execution, intent or SQL validity.
type SQLRelationProjection struct {
	Enabled  bool
	View     StructureTrack
	Retained uint8
	Omitted  uint32
	Evidence [2]SQLRelationEvidence
}

// SQLRelationEvidence retains the original track index for resolving
// Comparison.Previous. Raw ranges are half-open byte offsets within the
// scanned field or payload segment. A zero range means unavailable.
// Use HTTPSourceMap for the enclosing request's wire coordinates.
type SQLRelationEvidence struct {
	Index                                   uint8
	Comparison                              ragel.SQLComparison
	RawLeft, RawOperator, RawRight, RawLink [2]uint32
}

func (p *StructureProjection) projectSQLRelations(facts *ragel.SyntaxFacts, field *ragel.FieldSyntax, src *ragel.SQLRelations) {
	v := &p.SQLRelations
	v.View = p.FieldView()
	if v.View == StructureField {
		src = facts.Field.SQL.Copy()
		if src == nil {
			return
		}
	}
	v.Enabled = true
	v.Omitted = uint32(src.ComparisonCount) + src.OmittedComparisons
	if src.ComparisonCount == 0 {
		return
	}
	indices := [2]int{0, -1}
	best := -1
	for i, c := range src.Comparisons[:src.ComparisonCount] {
		rank := 0
		if c.Predicate != ragel.SQLNoScope {
			rank++
		}
		if c.Linked && c.Previous >= 0 && int(c.Previous) < i {
			rank += 2
		}
		if rank > best {
			best = rank
			indices = [2]int{i, -1}
			if rank >= 2 {
				indices = [2]int{int(c.Previous), i}
			}
		}
	}
	raw := func(from, to uint32) [2]uint32 {
		a, b := syntaxSource(facts, field, v.View, from, to)
		return [2]uint32{a, b}
	}
	for _, i := range indices {
		if i < 0 {
			break
		}
		c := src.Comparisons[i]
		a := &v.Evidence[v.Retained]
		a.Index, a.Comparison = uint8(i), c
		a.RawLeft = raw(c.LeftStart, c.LeftEnd)
		a.RawOperator = raw(c.OperatorStart, c.OperatorEnd)
		a.RawRight = raw(c.RightStart, c.RightEnd)
		if c.Linked {
			a.RawLink = raw(c.LinkStart, c.LinkEnd)
		}
		v.Retained++
		v.Omitted--
	}
}
