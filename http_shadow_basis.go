//go:build minirehs_regions

package secvec

// HTTPBehaviorBasis is a relation in the original behavior's field and
// interpretation. A detected behavior can lack sufficient context to act.
// In particular, a well formed SQL statement, a command name and a callback
// address can all occur in benign source or documentation.
type HTTPBehaviorBasis uint8

const (
	HTTPBasisUnknown HTTPBehaviorBasis = iota
	HTTPBasisPredicate
	HTTPBasisPipeline
	HTTPBasisPathTarget
	HTTPBasisMarkupCall
	HTTPBasisEntityReference
	HTTPBasisArgument
	HTTPBasisLinkedCall
	HTTPBasisScopedDirective
)
