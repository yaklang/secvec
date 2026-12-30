//go:build minirehs_regions

package plans

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/vecplan"
)

// AssignmentList describes a scalar that can carry an additional delimited
// record. Only separators in the owning view can end a pair.
func AssignmentList(limit int) ragel.KVListSpec {
	s := vecplan.AssignmentSpec(limit)
	s.Percent = ParameterViews().FormKeepNUL
	s.ExcludedPrefixes = []string{"http://", "https://", "data:"}
	return s
}
