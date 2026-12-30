package vecplan

import "github.com/yaklang/minirehs/ragel"

// IslandFields groups the available grammar products by spelling.
// Each bit is supplied by the compiled reducer, not a detector instance.
type IslandFields[T ~uint16] struct {
	Layout, Columns, Operand, Pair, Conditional, Compact, NumericAlternative T
}

func (s IslandFields[T]) For(view ragel.GrammarView) T {
	common := s.Layout | s.Columns | s.Operand | s.Pair | s.Conditional
	switch view {
	case ragel.FormView:
		return common | s.Compact
	case ragel.JSONView:
		return common | s.NumericAlternative
	case ragel.RawView:
		return common
	}
	return 0
}

// IslandSources declares the consumers of width substitutions. All
// three plans use the same activation alphabet and scalar grammar.
func IslandSources(a *ragel.ActivationPlan, scalar *ragel.SQLExprPlan) [3]*ragel.SourcePlan {
	var views [3]*ragel.SourcePlan
	for i, d := range islandSymbols[:len(views)] {
		p, e := ragel.CompileSourcePlan(a, d, scalar.FoldedRoleColumn)
		if e != nil {
			panic(e)
		}
		views[i] = p
	}
	return views
}
