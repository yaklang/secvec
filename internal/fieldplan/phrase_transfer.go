package fieldplan

import (
	"strings"

	"github.com/yaklang/minirehs/ragel"
)

const (
	phraseConfig uint64 = phraseFlag << (iota + 1)
	phraseOtherOption
	PhraseOriginalCase
)

const (
	completeAddress   = PhraseComplete | PhraseAddress
	completePipe      = PhraseComplete | PhrasePipeline
	transferAuthority = "[A-Za-z0-9.-]+(?::[0-9]{1,5})?"
	transferURI       = networkScheme + transferAuthority
	// Spaces are forbidden even within a quoted transfer locator.
	// Its local expression can contain just one complete program name.
	transferOutput = "(?:[$][(]" + SimpleHead + "[)]|\x60" + SimpleHead + "\x60)"
	transferTarget = transferURI + "(?:/|(?:[/#][^?]*)?[?]" + NativeNamePattern + "=)" + transferOutput
)

func transferRow(name string) ragel.PhraseState {
	const labelCommand = "(?:id|whoami|hostname|pwd|groups|env|uname|printenv|ls)"
	const transferLabel = "(?:[$](?:" + endpointIdentity + "|[{]" + endpointIdentity + "[}])|[$][(]" + labelCommand + "[)]|\x60" + labelCommand + "\x60)"
	const url = networkScheme + "[a-zA-Z0-9].*"
	const source = "-|/dev/stdin|/dev/fd/0"
	const active = ragel.WordBare | ragel.WordDoubleQuoted
	row := ragel.PhraseState{Name: name, SkipSeparators: true,
		Words: &ragel.PhraseWords{Quotes: "'\"", Reject: "#\\;&", RejectQuoted: " \t|"},
		Windows: []ragel.PhraseWindow{
			{After: networkScheme, Before: ":/?#", Qualified: true, Pattern: markedHost, Min: 9},
			{After: networkScheme, Before: ":/?#", Qualified: true},
			{After: "(?:" + networkScheme + ")?[$\x60][^./]*[.]", Before: "/", Qualified: true},
		},
	}
	// The case of configuration switches matters only for an exact
	// stream source. The original spelling is a separate projection.
	if name == "transfer-client" {
		row.Rules = []ragel.PhraseRule{
			{Pattern: source, Quoting: ragel.WordBare, Require: phraseConfig, Exclude: phraseOtherOption, Next: "config-output", Entered: PhraseOriginalCase},
			{Pattern: source, Quoting: ragel.WordBare, Next: "invalid-tail", Entered: PhraseOriginalCase},
			{Pattern: "-X|--request", Quoting: ragel.WordBare, Next: "transfer-method", Entered: phraseOtherOption},
			{Pattern: "-d|--data|--data-raw|--data-binary", Quoting: ragel.WordBare, Next: "transfer-data"},
			{Pattern: "-K|--config", Quoting: ragel.WordBare, Next: name, Exclude: phraseConfig, Entered: phraseConfig},
			{Pattern: "-[sSfL]+", Quoting: ragel.WordBare, Next: name, Exclude: phraseConfig},
		}
	}
	row.Rules = append(row.Rules,
		ragel.PhraseRule{Pattern: "-[a-zA-Z-]*", Quoting: ragel.WordBare, Next: name, Entered: phraseOtherOption},
		ragel.PhraseRule{Pattern: "(?:" + networkScheme + ")?" + transferLabel + addressSuffix, Quoting: active, Windows: 4, Output: completeAddress},
		// A complete dynamic target cannot introduce another consumer.
		ragel.PhraseRule{Pattern: transferTarget, Quoting: active, Windows: 2, Output: completeAddress | PhraseTarget, Next: "invalid-tail"},
		ragel.PhraseRule{Pattern: transferTarget, Quoting: active, Windows: 2, On: "|", Next: "invalid-tail"},
		ragel.PhraseRule{Pattern: networkScheme + "[A-Za-z0-9.-]+/?", Windows: 1, Output: completeAddress},
		ragel.PhraseRule{Pattern: url, On: "|", Next: "receiver"},
		ragel.PhraseRule{Pattern: url, Next: "transfer-follow"},
	)
	return row
}

func receivingPrograms() string {
	var patterns []string
	for _, role := range []string{"shell", "python", "perl", "php", "ruby", "node", "lua"} {
		patterns = append(patterns, ProgramPattern(role))
	}
	return "(?:" + strings.Join(patterns, "|") + ")"
}

func withTransferStates(states []ragel.PhraseState) []ragel.PhraseState {
	for _, g := range programGroups {
		if g.Role == "transfer" {
			states[0].Rules = append(states[0].Rules, ragel.PhraseRule{Pattern: programPattern(g), Next: g.Entry, Entered: PhraseOperand})
		}
	}
	program := receivingPrograms()
	const path = "/[A-Za-z0-9_./-]*[A-Za-z0-9_.-]"
	words := &ragel.PhraseWords{Quotes: "'\"", Reject: "#\\\x60"}
	limited := &ragel.PhraseWords{Quotes: "'\"", EmbeddedAfter: "=:", Reject: "#\x60|;&", Max: 12}
	host := []ragel.PhraseWindow{{After: networkScheme, Before: ":/?#", Qualified: true}}
	return append(states, transferRow("transfer-client"), transferRow("transfer-basic"),
		ragel.PhraseState{Name: "transfer-method", SkipSeparators: true, Rules: []ragel.PhraseRule{
			{Pattern: "(?i:post|put|patch)", Next: "transfer-client"},
		}},
		ragel.PhraseState{Name: "transfer-data", SkipSeparators: true, Words: &ragel.PhraseWords{Quotes: "'\"", Reject: "#\\|;&"}, Rules: []ragel.PhraseRule{
			{Pattern: "[$][(]" + SimplePadded + "[)]", Quoting: ragel.WordBare | ragel.WordDoubleQuoted, Max: 131, Next: "transfer-destination"},
			{Pattern: "\x60" + SimplePadded + "\x60", Quoting: ragel.WordBare | ragel.WordDoubleQuoted, Max: 130, Next: "transfer-destination"},
		}},
		ragel.PhraseState{Name: "transfer-destination", SkipSeparators: true, Words: &ragel.PhraseWords{Quotes: "'\"", Reject: "#\\\x60|;&"}, Windows: host, Rules: []ragel.PhraseRule{
			{Pattern: transferURI + "(?:[/?#].*)?", Windows: 1, Output: completeAddress},
		}},
		ragel.PhraseState{Name: "transfer-follow", SkipSeparators: true, Rules: []ragel.PhraseRule{
			lead("[|]", "receiver"), {Pattern: "-o|-O|--output|--output-document", Next: "transfer-save"},
		}},
		// Only a selected output path can later satisfy the file operand.
		// Whitespace and punctuation lead to distinct continuation rows.
		ragel.PhraseState{Name: "transfer-save", Reference: ragel.RememberWord, SkipSeparators: true, Words: words, Rules: []ragel.PhraseRule{
			{Pattern: path, On: ";", Next: "file-head"},
			{Pattern: path, On: "&", Next: "transfer-conjunction"},
			{Pattern: path, On: "|", Next: "receiver"},
			{Pattern: path, Next: "transfer-link"},
		}},
		ragel.PhraseState{Name: "transfer-link", SkipSeparators: true, Rules: []ragel.PhraseRule{
			lead(";", "file-head"), lead("&&", "file-head"), lead("[|]", "receiver"),
		}},
		ragel.PhraseState{Name: "transfer-conjunction", Rules: []ragel.PhraseRule{lead("&", "file-head")}},
		ragel.PhraseState{Name: "file-head", SkipSeparators: true, Rules: []ragel.PhraseRule{{Pattern: program, Next: "file-ref"}}},
		ragel.PhraseState{Name: "file-ref", Reference: ragel.RequireSameWord, SkipSeparators: true, Words: words, Rules: []ragel.PhraseRule{
			{Pattern: path, Output: completePipe},
		}},
		ragel.PhraseState{Name: "receiver", SkipSeparators: true, Rules: []ragel.PhraseRule{
			{Pattern: "tee", Next: "transfer-copy"},
			{Pattern: "(?i:cmd|powershell|pwsh)[.](?i:exe)", Output: completePipe},
			{Pattern: program, Next: "receiver-option", Output: completePipe},
		}},
		ragel.PhraseState{Name: "receiver-option", SkipSeparators: true, Rules: []ragel.PhraseRule{{Pattern: "-s?", Output: completePipe}}},
		ragel.PhraseState{Name: "transfer-copy", SkipSeparators: true, Words: &ragel.PhraseWords{}, Rules: []ragel.PhraseRule{
			{Pattern: StagedFilePattern, On: "|", Next: "receiver"},
			{Pattern: StagedFilePattern, Next: "copy-link"},
		}},
		ragel.PhraseState{Name: "copy-link", SkipSeparators: true, Rules: []ragel.PhraseRule{lead("[|]", "receiver")}},
		ragel.PhraseState{Name: "config-output", SkipSeparators: true, Words: limited, Rules: []ragel.PhraseRule{{Pattern: "-o|--output", Next: "config-file"}}},
		ragel.PhraseState{Name: "config-file", SkipSeparators: true, Words: limited, Rules: []ragel.PhraseRule{{Pattern: StagedFilePattern, Next: "config-address"}}},
		ragel.PhraseState{Name: "config-address", SkipSeparators: true, Words: limited, Windows: host, Rules: []ragel.PhraseRule{
			{Pattern: transferURI + "/[^?#]+(?:[?#].*)?", Windows: 1, Output: PhraseComplete},
		}},
	)
}

var receiverEntry = requiredEntry("receiver")

func ReceiverEntry() ragel.PhraseEntry { return receiverEntry }
