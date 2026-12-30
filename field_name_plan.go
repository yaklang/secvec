package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/vecplan"
)

type keyUses = vecplan.NameUse

const (
	useRoute       = vecplan.UseRoute
	useNavigation  = vecplan.UseNavigation
	useURL         = vecplan.UseURL
	usePassive     = vecplan.UsePassive
	useFetch       = vecplan.UseFetch
	useMetadata    = vecplan.UseMetadata
	useDirective   = vecplan.UseDirective
	useReserved    = vecplan.UseReserved
	useTarget      = vecplan.UseTarget
	useDestination = vecplan.UseDestination
)

func routingKey(key []byte) bool { return vecplan.NameForms(key)&useRoute != 0 }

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
