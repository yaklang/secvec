package vecplan

import "github.com/yaklang/minirehs/ragel"

const (
	entityExternal = 1 << (8 + iota)
	entityParameter
	entityEmbedded
	entityOneRef
	entityTwoRefs
	entityLocal
	entityIntroducer
)
const entityParamHead = 1 << 17
const entityIndirect = 1 << 18
const entityInvocation = 1 << 19
const entityToken = 1 << 20
const entityLong = 1 << 21

func longQuotedValue() *ragel.ASCIIClassifier {
	const key = "[^>\"'%\x00- ]+[\x00- ]+"
	const name = "(?:[\x00- ]+%?[\x00- ]*|%[\x00- ]*)" + key
	accept, err := ragel.CompileASCIIClassifier([]string{name + "\\\\?(?:\"[^\"]{128,}\"|'[^']{128,}')"}, 384)
	if err != nil {
		panic(err)
	}
	return accept
}

// Bind destinations to the declaration that owns the quoted value. Terms
// in the surrounding document have no bearing on an ordinary local label.
func entityContinuations() (ragel.AfterTerm, ragel.AfterTerm) {
	const sp = "[\x00- ]*"
	const key = "[^>\"'%\x00- ]+[\x00- ]+"
	const name = "(?:[\x00- ]+%?" + sp + "|%" + sp + ")" + key
	const param = sp + "%" + sp + key
	const q = "\\\\?(?:\"[^\"]*\"|'[^']*')"
	const external = "(?:(?i:system)|(?i:public)" + sp + q + ")" + sp + "\\\\?"
	const remote = "(?i:https?://|ftp://|file:|php:|expect:|jar:|netdoc:|gopher:|data:|dict:|ldaps?:|rmi:)"
	const path = "(?:/|.:[/\\\\]|\\\\\\\\)"
	const ref = "[&%][a-zA-Z0-9_.-]+;"
	const nested = "(?i:<!entity|&#x25;|&#37;)"
	value := func(trigger string) string {
		return "(?:\"[^\"]*" + trigger + "[^\"]*\"|'[^']*" + trigger + "[^']*')"
	}
	reference := func(quote string) string {
		body := "[^" + quote + "]*"
		return quote + body + ref + body + ref + body + quote
	}
	pattern := []string{
		name + external + "(?:" + value(remote) + "|\"" + sp + path + "[^\"]*\"|'" + sp + path + "[^']*')",
		param + external + "(?:\"[^\"]+\"|'[^']+')",
		name + "\\\\?" + value(nested),
		name + "\\\\?" + value(ref),
		name + "\\\\?(?:" + reference("\"") + "|" + reference("'") + ")",
		name + q,
		// An identifier may continue after the keyword. Only a separator
		// or parameter marker can begin a declaration on this spelling.
		"[\x00- %]",
	}
	form, err := ragel.CompileASCIIClassifier(pattern[:2], 1024)
	if err != nil {
		panic(err)
	}
	literal, err := ragel.CompileASCIIClassifier(pattern[2:], 1024)
	if err != nil {
		panic(err)
	}
	return ragel.AfterTerm{NonOverlapping: true, Trigger: 1 << conEntity, Offset: 8, Limit: 4096, NonASCII: 127, Form: form}, ragel.AfterTerm{NonOverlapping: true, Trigger: 1 << conEntity, Offset: 10, Limit: 4096, EndClass: 1 << conBuiltin, Terminal: ' ', NonASCII: 127, Form: literal}
}

func entityReference(f ragel.LanguageFacts) bool {
	return f.After&(entityExternal|entityParameter|entityEmbedded|entityTwoRefs) != 0 ||
		f.After&entityOneRef != 0 && f.Repeated&(1<<conEntity) != 0 ||
		f.After&entityLong != 0 && f.RepeatedAfter&entityToken != 0
}

// An unclosed declaration is invalid on a complete spelling. Only
// exhaustion of the declared lookahead can leave unresolved evidence.
func pendingEntity(f ragel.LanguageFacts) bool {
	return f.Bytes > 4096 && f.Terms[0]&(1<<conEntity|1<<conDoc) != 0 && !entityReference(f)
}
