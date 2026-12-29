package vecplan

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
)

// Stable classes used by the address projector. A prefix alone never
// assigns a family. It declares which child production can be live.
const (
	AddressPlain uint64 = 1 << iota
	AddressSecure
	AddressWrapper
	AddressMessage
	AddressAttribute
	AddressRepeated
	AddressEncoded
	AddressEncodedStandalone
	AddressRelative
)
const (
	addressKey uint64 = 1 << iota
	addressReserved
	addressMessageValue
	addressAttributeValue
)

// CompileDestinationLayout binds path and sub-reference evidence to the
// same reference reader as authority and port facts. The transport owner
// supplies the literal-plus and octet declarations.
func CompileDestinationLayout(percent *ragel.PercentPlan, octets *ragel.EscapePlan, max int) *ragel.ReferenceLayout {
	terms := fieldplan.CompileFieldLiterals([]ragel.LiteralBit{
		{Bit: 0, Text: "/etc/passwd"}, {Bit: 0, Text: "/etc/shadow"}, {Bit: 0, Text: "/etc/hosts"},
		{Bit: 0, Text: "/etc/group"}, {Bit: 0, Text: "/etc/crontab"}, {Bit: 0, Text: "/proc/self/"},
		{Bit: 0, Text: "/proc/1/"}, {Bit: 0, Text: "/var/run/docker.sock"}, {Bit: 0, Text: "/run/docker.sock"},
		{Bit: 0, Text: "/var/run/secrets/kubernetes.io/"}, {Bit: 0, Text: "/android_asset/"},
		{Bit: 0, Text: "/c:/windows/"}, {Bit: 0, Text: "/windows/win.ini"}, {Bit: 0, Text: "/windows/system32/"},
		{Bit: 1, Text: "/get "}, {Bit: 1, Text: "/post "}, {Bit: 1, Text: "/put "},
		{Bit: 1, Text: "/delete "}, {Bit: 1, Text: "/info "}, {Bit: 1, Text: "/stats "},
		{Bit: 1, Text: "/config "}, {Bit: 1, Text: "/auth "}, {Bit: 1, Text: "/set "}, {Bit: 1, Text: "/eval "},
		{Bit: 2, Text: ".sock"},
	})

	prefix := fieldplan.CompileWireForms(
		"(?i:http://)", "(?i:https://)",
		`(?i:intent://|android-app://|itms-apps://|market://|ms-msdt:|search-ms:)`,
		"(?i:mailto:|sms:)", "(?i:tel:)", "(?i:location:)",
		"(?i:https?:%2f%2f|%68%74%74%70|%252f%252f|%255c%255c|%5c/|/%5c)",
		"(?i:http%3a%2f%2f|%2f%2f|%5c%5c)", "//",
	)
	keys := fieldplan.CompileWireForms(
		`(?i:url|uri|to|u|src|next|next_url|redirect|redirect_url|return|returnurl|return_url|return_to|goto|forward|forward_url|dest|destination|continue|redir|ret|rurl|out|go|r|target)`,
		"(?i:redirect_uri|callback)", "(?i:body)", "(?i:ext|postd|isub)",
	)
	hosts := fieldplan.CompileWireForms(
		`(?i:.*\.service\.consul|.*\.node\.consul|.*\.consul)`,
		`(?i:.*\.svc\.cluster\.local|.*\.svc|.*\.kube-system)`,
		`(?i:metadata\.google\.internal|metadata\.goog|instance-data|169\.254\.169\.254\.nip\.io)`,
		"(?i:localhost[.]localdomain[.]?)",
	)
	p, err := ragel.CompileReferenceLayout(ragel.ReferenceLayoutSpec{
		Reference: destinationSyntax, Prefix: prefix, Keys: keys, Host: hosts, Terms: terms,
		Segment:         fieldplan.CompileWireForms(`(?i:admin|internal|private|actuator|debug|metrics|manager|_cat|_cluster|_nodes|_search|config_dump|server_info|containers|exec|pods|secrets|version|v2\.0)`),
		Dispatch:        fieldplan.CompileWireForms(`(?i:go|out|jump|redirect|redir|redirect-to|r|proxy|fetch|img|preview|login|logout|signin|forward|next|return|url|continue|open|webview|callback|301|302|307)`),
		PathPrefix:      fieldplan.CompileWireForms("(?i:/v1/)"),
		DirectPrefix:    fieldplan.CompileWireForms("(?i:/run/|/var/run/)"),
		EscapePrefixes:  AddressEncoded | AddressEncodedStandalone,
		FramingPrefixes: AddressPlain | AddressSecure | AddressRelative,
		Framing:         fieldplan.CompileFieldLiterals([]ragel.LiteralBit{{Text: "%2f@"}, {Text: "%2f%40"}}),
		ValueTerms:      fieldplan.CompileFieldLiterals([]ragel.LiteralBit{{Text: "http://"}, {Text: "https://"}, {Text: "http%3a%2f%2f"}, {Text: "https%3a%2f%2f"}}),
		AssignmentKeys:  addressKey, ChildKeys: addressKey, ExceptKeys: addressReserved,
		QueryKeys: addressMessageValue, AttributeKeys: addressAttributeValue,
		QueryPrefixes: AddressMessage, AttributePrefixes: AddressAttribute, RepeatedPrefix: AddressRepeated,
		ChildPrefixes: AddressWrapper, Leading: "。。",
		Percent: percent, Fold: PlainFold(), Escape: octets,
		MaxBytes: max, MaxNested: 1024, MaxRewrite: 1024, MaxEscape: 256,
	})
	if err != nil {
		panic(err)
	}
	return p
}
