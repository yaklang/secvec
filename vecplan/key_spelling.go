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
	p, err = p.WithAdditionalForms(fieldplan.SupplementalForms())
	if err != nil {
		panic(err)
	}
	return p
}()

// NamedRole is the exact whole-key class before shape and location policy.
func NamedRole(forms uint64) uint8 { return uint8(forms >> 16) }

// CountValueForms describes at least four significant decimal digits.
// The field width constraint is evaluated against the admitted spelling.
var countValueForms = fieldplan.CompileWireForms(fieldplan.LargeNumberForm)

func CountValueForms() *ragel.ASCIIClassifier { return countValueForms }

type AssignmentSignals uint8

const (
	RequestCredential AssignmentSignals = 1 << iota
	RequestProcedure
	RequestBulk
)

func AssignmentEvidence(forms, value uint64, width int) AssignmentSignals {
	var out AssignmentSignals
	if forms&fieldplan.FormAuth != 0 {
		out |= RequestCredential
	}
	if forms&fieldplan.FormRPC != 0 {
		out |= RequestProcedure
	}
	if forms&fieldplan.FormCount != 0 && width <= 12 && value&1 != 0 {
		out |= RequestBulk
	}
	return out
}

// TokenEvidence consumes the original token spelling. A missing token
// cannot provide a positive numeric proof, even if its prefix matched.
func TokenEvidence(key, token ragel.SpellingFacts, width int) AssignmentSignals {
	if !key.Present {
		return 0
	}
	var count uint64
	if token.Present && token.Forms&fieldplan.FormLarge != 0 {
		count = 1
	}
	return AssignmentEvidence(key.Forms, count, width)
}

// NeedsCount restricts a value subscription to the selected key and
// original model width. CountBinding fuses it with the terminal grammar.
func NeedsCount(name ragel.SpellingFacts, width int) bool {
	return name.Present && name.Forms&fieldplan.FormCount != 0 && width >= 4 && width <= 12
}
func CountBinding() ragel.FlowBinding { return fieldplan.CountBinding() }

// CountText and CountBinding share one terminal. The compiler checks
// their identity before it binds a value to the projection cursor.
func CountText() (*ragel.GrammarPlan, error) {
	return compileText(ragel.GrammarLimits{}, CountBinding())
}

func CountSignal(forms uint64) AssignmentSignals {
	if forms&fieldplan.TextLargeNumber != 0 {
		return RequestBulk
	}
	return 0
}

// KeyRoles carries independent whole-name roles beyond the parameter
// model's single role byte. Length applies before any value decoding.
type KeyRoles uint16

const (
	KeyLink KeyRoles = 1 << iota
	KeyFile
	KeyProtocol
	KeyMarkdown
	KeyCallback
	KeyAllowTLS
	KeyDirectoryFilter
)

func ProjectKeyRoles(n int, forms uint64) KeyRoles {
	out := KeyRoles(forms / fieldplan.FormLink)
	if n < 3 || n > 40 {
		out &^= KeyLink
	}
	return out
}
