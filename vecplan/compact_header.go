package vecplan

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
)

const (
	headEscape = 1 << iota
	headAlgorithm
	headNone
	headReference
	headRemote
	headKey
	headSpecial
)

var tokenPrivilege = fieldplan.CompileFieldLiterals([]ragel.LiteralBit{
	{Text: `"admin"`}, {Text: `"root"`}, {Text: `"superuser"`}, {Text: `"system"`}, {Text: `"role":"admin"`}, {Text: `"is_admin":true`},
})

// ClaimTerms is shared with the standalone projection. Only committed
// symbols from the second part can advance this dictionary.
func ClaimTerms() *ragel.LiteralMask { return tokenPrivilege }

func compactHeader() *ragel.RadixSeries {
	var keys []ragel.LiteralBit
	for i, set := range [][]string{
		{"\\"}, {"\"alg\""}, {"none"}, {"\"jku\"", "\"x5u\""}, {"http:", "https:"}, {"\"kid\""}, {"../", "/dev/null", "/proc/", "/etc/", "' union ", "\" union ", "|", ";"},
	} {
		for _, k := range set {
			keys = append(keys, ragel.LiteralBit{Bit: i, Text: k})
		}
	}
	dictionary, err := ragel.CompileLiteralMask(keys)
	if err != nil {
		panic(err)
	}
	// The unambiguous sublanguage permits one top-level reference
	// bound to an ordinary DNS name and path. No escapes, userinfo, IP
	// aliases, fragments, additional references or nested objects.
	const ws = "[ \t\r\n]*"
	const sep = ws + ":" + ws
	const comma = ws + "," + ws
	const dns = "[a-zA-Z](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?"
	const https = `"(?i:https)://` + dns + "(?:[.]" + dns + `)+(?:/[a-zA-Z0-9_./+~=-]*)?"`
	// Opaque sibling values cannot themselves contain a URL or
	// escape. Repeated role-bearing names disqualify the closed proof.
	const simple = `"(?i:[a-z0-9_]+|x5t#s256)"` + sep + `"[a-zA-Z0-9._=+#/-]+"`
	const alg = `"(?i:alg)"` + sep + `"[a-zA-Z0-9._=+#:/-]+"`
	const field = "(?:" + simple + "|" + alg + ")"
	const reference = `"(?i:jku|x5u)"` + sep + https
	const closed = "[{]" + ws + "(?:" + field + comma + ")*" + reference + "(?:" + comma + field + ")*" + ws + "[}]" + ws
	const first = "(?s:.*)[{,]" + ws
	const keyValue = first + "\"(?i:kid)\"" + sep + "\"[^\"]*(?i:[.][.]/|/dev/null|/proc/|/etc/|' union |[|;])[^\"]*\"" + ws + "[,}]"
	const plainRef = first + "\"(?i:jku|x5u)\"" + sep + "\"(?i:http)://[^\"]*\"" + ws + "[,}]"
	form, err := ragel.CompileASCIIClassifier([]string{
		"(?s:.*)[{,][ \\t\\n\\r]*\"[aA][lL][gG]\"[ \\t\\r\\n]*:[ \\t\\n\\r]*\"[ \\t]*[nN][oO][nN][eE][ \\t]*\"[ \\t\\r\\n]*[,}]",
		"(?s:.*)[{,][ \\t\\n\\r]*\"[aA][lL][gG]\"[ \\t\\r\\n]*:[ \\t\\n\\r]*\"[ \\t]*(?i:eddsa|[hrep]s(?:256|384|512))[ \\t]*\"[ \\t\\r\\n]*[,}]",
		closed, keyValue, plainRef,
	}, 1024)
	if err != nil {
		panic(err)
	}
	p := &ragel.RadixSeries{Forms: form, BodyClasses: ClaimTerms(), BodyIf: 2, BodyMax: 1024, Lead: "eyJ", Min: 8, Max: 512, Separator: '.', Classes: dictionary}
	for _, c := range []byte("0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ") {
		p.RejectBefore[c>>6] |= 1 << (c & 63)
	}
	p.Boundaries[0] = 1<<33 - 1
	for _, c := range []byte("\"'&,}];") {
		p.Boundaries[c>>6] |= 1 << (c & 63)
	}
	return p
}

// This projection only needs to know whether a compact record can
// change a coordinate. It does not consume or expose the opaque body.
// Escaped key names and ambiguous values still require semantic proof.
func pendingIdentity(h ragel.RadixSeriesFacts) bool {
	if !h.Valid || h.Decoded < 10 || h.Body < 4 {
		return false
	}
	m := h.Terms[0]
	return m&headEscape != 0 || m&headAlgorithm != 0 && (m&headNone != 0 || !h.Tail) || m&headReference != 0 && m&headRemote != 0 || m&headKey != 0 && m&headSpecial != 0
}

// Known algorithms retain their existing independent tail checks.
// Only a closed, flat spelling can prove that a URL token does not
// constitute differential evidence for the embedding.
func compactUnresolved(h ragel.RadixSeriesFacts) bool {
	if h.Forms&3 != 0 {
		return false
	}
	const ambiguous = headEscape | headNone | headSpecial
	return h.Repeated&(headReference|headKey|headAlgorithm) != 0 || h.FinalForms&4 == 0 || h.Terms[0]&ambiguous != 0
}

func compactMismatch(h ragel.RadixSeriesFacts) bool {
	if !h.Valid || h.Decoded < 10 || h.Body < 4 {
		return false
	}
	if h.Forms&1 != 0 && !h.InvalidTail {
		return true
	}
	return h.Forms&2 != 0 && !h.Tail && h.BodyStatus&ragel.Truncated == 0 && h.BodyTerms[0] != 0
}

// RadixIdentity projects compact header tamper evidence directly from
// RadixSeriesFacts without requiring the full multi-view ContainerFacts.
func RadixIdentity(h ragel.RadixSeriesFacts) (keyDirective, remoteKey, unsigned, needsHeader bool) {
	if !pendingIdentity(h) {
		return false, false, false, false
	}
	return h.Forms&8 != 0, h.Forms&16 != 0, compactMismatch(h), compactUnresolved(h)
}
