package secvec

import "github.com/yaklang/minirehs/ragel"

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
	useTarget      = useNavigation | useURL
	useDestination = useRoute | useTarget | usePassive | useFetch
)

// Compile all variants once. A routing suffix is optional only on the
// first group. Bare target and decorated success are distinct cases.
var nameForms = func() *ragel.ASCIIClassifier {
	const suffix = "[-_]?(?:url|uri|to)"
	forms, err := ragel.CompileASCIIClassifier([]string{
		"(?i:(?:next|redirect|callback|return|continue|goto|dest|destination|forward|back)(?:" + suffix + ")?|target|(?:success|failure|cancel|fallback)" + suffix + ")",
		"(?i:next|target|redirect|redirect_url|redirect_uri|callback|return|return_to|return_url|continue)",
		"(?i:url|uri|goto|dest|destination|out|view|forward|forward_url|to|u|href|link)",
		"(?i:bcn|beacon|src|href|url|uri|u|link|ref|referrer|referer|origin|domain|host|name|targeturl|" +
			"target_url|image|image_url|img|icon|logo|avatar|asset|resource|script|style|stylesheet|cdn|media|" +
			"video|audio|poster|thumb|thumbnail|banner|cover|preview|caption|description|summary|title|alt|xpath|" +
			"markdown|code|regex|pattern)",
		"(?i:endpoint|target_url|service_url|proxy|proxy_url|webhook|webhook_url|fetch|fetch_url|source_url)",
		"(?i:scope|rid|page|lang|limit|offset|format|mode|type|id|token)",
		"text|prompt|content|user_prompt|user_message",
	}, 512)
	if err != nil {
		panic(err)
	}
	return forms
}()

func routingKey(key []byte) bool { return keyUses(nameForms.Classify(key))&useRoute != 0 }

func hasNameUse(key string, want keyUses) bool {
	return keyUses(nameForms.Classify([]byte(key)))&want != 0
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
