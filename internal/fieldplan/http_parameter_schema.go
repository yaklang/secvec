package fieldplan

import (
	"github.com/yaklang/minirehs/ragel"
	"strings"
)

// A prefix admits an optional local grammar. No prefix is a decision.
// The HTTP framer has already accounted for '+' in query and form data.
const MaxArgumentBytes = 1024

// A field name has one spelling, independent of how many views of the
// value are inspected. The last component uses case-sensitive spellings.
// Marker classes and lexical witnesses are separate facts.
const (
	KeyBracket ragel.Class = 1 << iota
	KeyClass
	KeyUnderscore
	KeyCtor
	KeyProto
	KeySeparator
	KeyLeadingDot
	KeyJava
	KeyDollar
	KeyFileLead
	KeyDollarPrefix
)

var bindingKeys = func() *ragel.TextPlan {
	var words []ragel.Word
	add := func(class ragel.Class, mode ragel.WordMatch, fold bool, terms ...string) {
		for _, s := range terms {
			words = append(words, ragel.Word{ID: ragel.WordID(len(words) + 1), Text: s, Match: mode, FoldASCII: fold, Class: class})
		}
	}
	add(KeyBracket, ragel.WordContains, true, "[prototype][")
	add(KeyClass, ragel.WordContains, true, "class.module.classloader.")
	add(KeyUnderscore, ragel.WordContains, true, "__proto__")
	add(KeyCtor, ragel.WordContains, true, "constructor")
	add(KeyProto, ragel.WordContains, true, "prototype")
	add(KeySeparator, ragel.WordContains, false, "[", "]", ".", ":", "\"", "'", "%")
	add(KeyLeadingDot, ragel.WordPrefix, false, ".")
	add(KeyFileLead, ragel.WordPrefix, true, "f")
	add(KeyDollarPrefix, ragel.WordPrefix, false, "$")
	add(KeyJava, ragel.WordExact, false, "@type", "@class")
	add(KeyJava, ragel.WordSuffix, false, ".@type", ".@class")
	add(KeyDollar, ragel.WordExact, false, "$type", "__type")
	add(KeyDollar, ragel.WordSuffix, false, ".$type", ".__type")
	p, err := ragel.CompileTextPlan(ragel.TextSpec{Words: words, Forms: nameForms})
	if err != nil {
		panic(err)
	}
	return p
}()

// Upper bits are independent of the eight uses and the role byte.
const (
	FormAuth uint64 = 1 << (24 + iota)
	FormRPC
	FormCount
	FormLarge
	FormLink
	FormFile
	FormProtocol
	FormMarkdown
	FormCallback
	FormAllowTLS
	FormDirectoryFilter
)

// Role suffixes accept a whole name, a delimited component, or a
// transition from lower-case ASCII or a digit to an upper-case initial.
// Length is an independent constraint on the enclosing name.
const linkRoleForm = "(?i:url|uri|href|src|action|link|redirect|target)" +
	"|[a-zA-Z][-a-zA-Z0-9_]*[-_](?i:url|uri|href|src|action|link|redirect|target)" +
	"|(?:[a-z]|[a-zA-Z][-a-zA-Z0-9_]*[a-z0-9])(?:U(?i:rl|ri)|H(?i:ref)|S(?i:rc)|A(?i:ction)|L(?i:ink)|R(?i:edirect)|T(?i:arget))"

const LargeNumberForm = "0*[1-9][0-9]{3,}"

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
		"text|prompt|content|user_prompt|user_message", strings.Join(commonReserved, "|"),
		// Higher outputs carry the semantic key role. Reserve bits 8..15
		// for framing-specific classes. Each role has disjoint spellings.
		"(?i:id|user_id|userid|order_id|uuid|sku|account|username)",                                                                       // Identifier
		"(?i:page|limit|page_size|offset|size|count|qty|rows|price|amount|timestamp)",                                                     // Number
		"(?i:authorization|proxy-authorization|token|access_token|refresh_token|session|sessionid|sid|csrf|csrf_token|api_key|x-api-key)", // Token
		"(?i:password|passwd|pass|pwd|client_secret|otp|totp)",                                                                            // Credential
		"(?i:_uri_path|url|uri|href|link|redirect|redirect_uri|return_url|next|referer|origin|path|target|callback)",                      // URL
		"(?i:q|query|keyword|search|text|comment|message|description|title)",                                                              // Text
		"(?i:json|payload|document|xml)",                                                                                                  // Document
		"(?i:file|filename|upload|attachment)",                                                                                            // File
		"(?i:password|passwd|pass|pwd|grant_type|client_secret|otp|totp)",
		"(?i:jsonrpc)",
		"(?i:limit|page_size|rows)",
		LargeNumberForm,
	}, 1024)
	if err != nil {
		panic(err)
	}
	// Preserve the original eight independent name-use flags.
	forms, err = forms.WithOutputs(1, 2, 4, 8, 16, 32, 64, 128,
		1<<16, 2<<16, 3<<16, 4<<16, 5<<16, 6<<16, 7<<16, 8<<16, FormAuth, FormRPC, FormCount, FormLarge)
	if err != nil {
		panic(err)
	}
	return forms
}()

// Independent cyclic suffixes advance on the same name bytes. The
// product with all of the exact names exceeds the terminal state budget.
func SupplementalForms() *ragel.ASCIIClassifier { return supplementalForms }

// Bits 48..52 encode mutually exclusive whole-name relations. Zero
// denotes an ordinary name. Bits 28..43 remain separate role flags.
const (
	RelationBase        uint64 = 1 << 48
	FormText            uint64 = 1 << 53
	FormVariables       uint64 = 1 << 54
	FormMetadataType    uint64 = 1 << 55
	FormMetadataContext uint64 = 1 << 56
)

var supplementalForms = func() *ragel.ASCIIClassifier {
	forms := []string{
		linkRoleForm, "(?i:file)", "(?i:protocol)", "(?i:markdown)",
		"(?i:redirect_uri|callback|target)", "(?i:next|redirect|forward|goto)", "(?i:filter|ldapFilter|ldap_filter)",
	}
	outputs := []uint64{FormLink, FormFile, FormProtocol, FormMarkdown, FormCallback, FormAllowTLS, FormDirectoryFilter}
	for i, words := range [...]string{
		"login|email|user|username|account", "password|passwd|pwd|otp",
		"client_id|clientid", "grant_type|response_type",
		"search|q|keyword|term", "page|limit|page_size|offset|filter|sort",
		"role|speaker", "content|message|text",
		"event|event_type|action", "time|timestamp|ts|created_at",
		"metric|measurement|series", "value|reading",
		"sku|product|product_id|item_id", "qty|quantity|units",
		"query", "operationname|operation_name",
	} {
		forms = append(forms, "(?i:"+words+")")
		outputs = append(outputs, uint64(i+1)*RelationBase)
	}
	forms = append(forms, "text", "variables", "@type", "@context")
	outputs = append(outputs, FormText, FormVariables, FormMetadataType, FormMetadataContext)
	suffixes, err := ragel.CompileASCIIClassifier(forms, 1024)
	if err != nil {
		panic(err)
	}
	suffixes, err = suffixes.WithOutputs(outputs...)
	if err != nil {
		panic(err)
	}
	return suffixes
}()

// The same compiled name grammar is used for URL query and form fields.
// Membership of a name or a shape never certifies its value.
var (
	commonNameWords = []string{"..", "union", "select"}
	commonReserved  = []string{"__proto__", "__type", "constructor", "prototype", "@type"}
)

// One transport declaration is shared by the admission hint, complete
// projection and scalar classifiers. The alphabet excludes high bytes,
// C0 other than horizontal tab, and DEL. Only the policy owns the set of
// leading octets that can introduce an operation.
var scalarTransfers = func() *ragel.TransferPlan {
	const letters = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
	p, err := ragel.CompileTransferPlan(ragel.TransferSpec{
		KeyFirst: letters, KeyRest: letters + "_0123456789",
		MaxName: 24, MinAssigned: 7, MaxPercent: 258, MaxBase64: 344,
		HexLead: ";&|$\x60",
		Reject:  [4]uint64{0xffffffff &^ (1 << '\t'), 1 << 63, ^uint64(0), ^uint64(0)},
	})
	if err != nil {
		panic(err)
	}
	return p
}()

func BindingKeys() *ragel.TextPlan { return bindingKeys }

func NameForms() *ragel.ASCIIClassifier { return nameForms }

func ScalarTransfers() *ragel.TransferPlan { return scalarTransfers }

func CommonNameWords() []string { return append([]string(nil), commonNameWords...) }

func CommonReserved() []string { return append([]string(nil), commonReserved...) }
