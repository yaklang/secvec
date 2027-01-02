package fieldplan

import "github.com/yaklang/minirehs/ragel"

const (
	knownMarker      = "(?i:oast|dnslog|oob|interactsh)"
	labelPart        = "[A-Za-z0-9-]+"
	markedHost       = "(?:" + labelPart + "[.]" + knownMarker + "[.]" + labelPart + "[.]|" + knownMarker + "[0-9]+[.]" + labelPart + "[.])[A-Za-z0-9.-]+"
	networkScheme    = "(?i:https?://)"
	endpointIdentity = "(?:USER|USERNAME|LOGNAME|HOSTNAME|HOST|UID|EUID|COMPUTERNAME|USERDOMAIN)"
	dynamicLabel     = "(?:[$](?:" + endpointIdentity + "|[{]" + endpointIdentity + "[}])|" + operationLabel + ")"
	// The label ends at the first dot or slash. A file operand cannot
	// be embedded here even when valid in the whole-operation grammar.
	labelBody      = "[ \t]*" + SimpleNoPath + "[ \t]*"
	operationLabel = "(?:[$][(]" + labelBody + "[)]|\x60" + labelBody + "\x60)"
	addressSuffix  = "[.][A-Za-z0-9.-]+(?s:/.*)?"
)

func networkRule(name string, options ...ragel.PhraseRule) ragel.PhraseState {
	rules := append(options,
		ragel.PhraseRule{Pattern: markedHost, Min: 9, Output: PhraseComplete | PhraseAddress, Windows: 1},
		ragel.PhraseRule{Pattern: dynamicLabel + addressSuffix, Output: PhraseComplete | PhraseAddress, Windows: 2 | 4, Quoting: ragel.WordBare | ragel.WordDoubleQuoted},
		ragel.PhraseRule{Pattern: networkScheme + dynamicLabel + addressSuffix, Output: PhraseComplete | PhraseAddress, Windows: 2 | 8, Quoting: ragel.WordBare | ragel.WordDoubleQuoted},
	)
	return ragel.PhraseState{Name: name, SkipSeparators: true, Words: &ragel.PhraseWords{Quotes: "'\"", Reject: "#\\|;&"}, Rules: rules,
		Windows: []ragel.PhraseWindow{
			{Qualified: true},
			{After: "[^.]+[.]", Before: "/", Qualified: true},
			{Before: ".", Min: 2, Max: 63},
			{After: networkScheme, Before: ".", Min: 2, Max: 63},
		}}
}

func withNetworkStates(states []ragel.PhraseState) []ragel.PhraseState {
	const dest = "network-destination"
	for _, g := range programGroups {
		if g.Role == "network" {
			states[0].Rules = append(states[0].Rules, ragel.PhraseRule{Pattern: programPattern(g), Next: g.Entry, Entered: PhraseOperand})
		}
	}
	return append(states, networkRule(dest),
		networkRule("network-dig", ragel.PhraseRule{Pattern: "[+]short|(?i:a|aaaa|txt|mx|cname|ns|ptr)", Next: dest}),
		networkRule("network-ping", ragel.PhraseRule{Pattern: "-[cn][0-9]{1,3}", Next: dest}, ragel.PhraseRule{Pattern: "-[cn]", Next: "network-count"}),
		ragel.PhraseState{Name: "network-count", SkipSeparators: true, Rules: []ragel.PhraseRule{{Pattern: "[0-9]{1,3}", Next: dest}}},
		ragel.PhraseState{Name: "network-getent", SkipSeparators: true, Words: &ragel.PhraseWords{Quotes: "'\""}, Rules: []ragel.PhraseRule{{Pattern: "hosts|ahosts", Next: dest}}},
	)
}
