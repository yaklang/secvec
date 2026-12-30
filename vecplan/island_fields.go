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
