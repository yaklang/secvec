package main

import "github.com/yaklang/minirehs/ragel"

var sqlComparators = [...]string{
	0: "unknown", ragel.SQLEqual: "eq", ragel.SQLNotEqual: "ne", ragel.SQLLess: "lt",
	ragel.SQLLessEqual: "le", ragel.SQLGreater: "gt", ragel.SQLGreaterEqual: "ge",
	ragel.SQLIs: "is", ragel.SQLIsNot: "is_not", ragel.SQLIsDistinctFrom: "is_distinct_from",
	ragel.SQLIsNotDistinctFrom: "is_not_distinct_from", ragel.SQLLike: "like", ragel.SQLILike: "ilike",
	ragel.SQLRegexp: "regexp",
	ragel.SQLRLike:  "rlike", ragel.SQLNotRLike: "not_rlike", ragel.SQLNotLike: "not_like",
	ragel.SQLNotILike: "not_ilike", ragel.SQLNotRegexp: "not_regexp",
}

var sqlScopeKinds = [...]string{
	ragel.SQLNoScope: "", ragel.SQLWhere: "where", ragel.SQLHaving: "having", ragel.SQLJoinOn: "join_on",
	ragel.SQLUsing: "using", ragel.SQLProjection: "projection", ragel.SQLSource: "from",
	ragel.SQLStatement: "statement", ragel.SQLGroup: "group", ragel.SQLSubquery: "subquery", ragel.SQLCall: "call",
}

type sqlProjection struct {
	Comparisons        []ragel.SQLComparison `json:"comparisons"`
	Scopes             []ragel.SQLScope      `json:"scopes"`
	OmittedComparisons uint32                `json:"omitted_comparisons"`
	OmittedScopes      uint32                `json:"omitted_scopes"`
	// On transformed tracks each entry is a raw operand/operator
	// projection or null when the whole comparison has no single source.
	Raw []*[6]uint32 `json:"raw_ranges,omitempty"`
}

func projectSQL(x *ragel.SQLRelations, source func(uint32, uint32) (uint32, uint32, bool)) *sqlProjection {
	if x == nil {
		return nil
	}
	p := &sqlProjection{Comparisons: x.Comparisons[:x.ComparisonCount], Scopes: x.Scopes[:x.ScopeCount],
		OmittedComparisons: x.OmittedComparisons, OmittedScopes: x.OmittedScopes}
	if source == nil {
		return p
	}
	p.Raw = make([]*[6]uint32, len(p.Comparisons))
	for i, c := range p.Comparisons {
		if _, _, ok := source(c.LeftStart, c.RightEnd); !ok {
			continue
		}
		a, b, left := source(c.LeftStart, c.LeftEnd)
		d, e, op := source(c.OperatorStart, c.OperatorEnd)
		f, g, right := source(c.RightStart, c.RightEnd)
		if left && op && right {
			p.Raw[i] = &[6]uint32{a, b, d, e, f, g}
		}
	}
	return p
}

func projectFieldSQL(x *ragel.SQLRelations, f *ragel.FieldSyntax) *sqlProjection {
	if f == nil {
		return nil
	}
	return projectSQL(x, f.RawRange)
}

func projectTrackSQL(sc *ragel.Scratch, track ragel.TrackKind) *sqlProjection {
	return projectSQL(sc.SQLRelations(track), func(i, j uint32) (uint32, uint32, bool) {
		a, b, ok := sc.TrackRawRange(track, int(i), int(j))
		return uint32(a), uint32(b), ok
	})
}
