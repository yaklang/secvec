package vecplan

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
)

// NameSpelling compiles the original case-sensitive key sketch into
// the same program as folded roles and exact binding classes.
func NameSpelling() *ragel.SpellingPlan { return nameSpelling }

var nameSpelling = func() *ragel.SpellingPlan {
	p, err := ragel.CompileSpelling("K:", fieldplan.BindingKeys())
	if err != nil {
		panic(err)
	}
	return p
}()

// NamedRole is the exact whole-key class before shape and location policy.
func NamedRole(forms uint64) uint8 { return uint8(forms >> 16) }
