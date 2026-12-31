package vecplan

import "github.com/yaklang/minirehs/ragel"

// ExpressionProducts declares the structural facts used by the predicate,
// relation and invocation heads. It carries no transport knowledge.
func ExpressionProducts() ragel.ColumnProducts {
	return ragel.ColumnPredicates | ragel.ColumnSequences | ragel.ColumnInvocations | ragel.ColumnArguments | ragel.ColumnMarkup
}
