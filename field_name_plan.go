package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
)

// Whole-name forms have independent outputs. A name may have more
// than one use. In particular a resource key need not initiate navigation.
type keyUses uint8

const (
	useRoute keyUses = 1 << iota
	useNavigation
	useURL
	usePassive
	useFetch
	useMetadata
	useDirective
	useReserved
	useTarget      = useNavigation | useURL
	useDestination = useRoute | useTarget | usePassive | useFetch
)

func routingKey(key []byte) bool { return keyUses(fieldplan.NameForms().Classify(key))&useRoute != 0 }

func hasNameUse(key string, want keyUses) bool {
	return keyUses(fieldplan.NameForms().Classify([]byte(key)))&want != 0
}

// The identifier grammar also serves standalone assignment records.
// Some whole-key roles have their own cross-location comparison policy.
const (
	maxPairIdentifier = 33
	pairIdentifier    = 1
)

var pairKeyForms = func() *ragel.ASCIIClassifier {
	forms, err := ragel.CompileASCIIClassifier([]string{"[A-Za-z_][A-Za-z0-9_-]*", "(?i:role|admin|_method)"}, 64)
	if err != nil {
		panic(err)
	}
	return forms
}()

func isHPPIdent(key []byte) bool {
	return len(key) <= maxPairIdentifier && pairKeyForms.Classify(key)&pairIdentifier != 0
}
