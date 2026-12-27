package fieldplan

import (
	"github.com/yaklang/minirehs/ragel"
	"sync"
)

// Both admission policies consume identical maximal identifier runs,
// adjacent-pair evidence and folded literal facts. Only the delimited
// profile permits escaped separators. An escape is never part of a word.
const (
	scalarStart   = "[A-Za-z0-9_][A-Za-z0-9_-]*"
	scalarWord    = "[A-Za-z0-9_-]+"
	scalarJoining = scalarStart + "(?:[.~]" + scalarWord + ")*"
	scalarList    = scalarStart + "(?:[.~|:,]" + scalarWord + ")*"
	scalarEscList = scalarStart + "(?:(?:[.~|:,]|%(?:7[cC]|3[aA]|2[cC]))" + scalarWord + ")*"
)

// The time-shaped list exclusion is evaluated on the source, before
// a percent transform changes separator widths.
var scalarWireForms = CompileWireForms(scalarList, scalarEscList, ".{4}-.{2}-.{2}[Tt].*")

const (
	PlainList uint64 = 1 << iota
	EscapedList
	ListDate
)
const (
	JoinedForm uint64 = 1 << iota
	VersionForm
	DashForm
	TimeForm
	CarrierForm
	ArchiveForm
)

// Restricted to scalarJoining: only these CMF/FLG pairs in its ASCII
// alphabet satisfy RFC 1950. Stored blocks require complementary LEN
// bytes, impossible in ASCII. Keep only fixed and dynamic blocks.
const scalarCompressed = "(?:hC|HK|XG|8O)[bcdejklmrstuzBCDEJKLMRSTUZ2345-]"

const ScalarDestination ragel.Class = 1

var scalarWordPlan = func() *ragel.TextPlan {
	s := ragel.TextSpec{
		Forms: CompileBoundedWireForms(1024, scalarJoining, "[vV][0-9]+(?:[.][0-9]+)+", "-", "[12]"+timeBody,
			"(?:P[DHCGK]|"+scalarCompressed+").*", ".*GBMB"),
		WordStats: true,
	}
	for i, literal := range []string{"2852", "2130", "0177", "aced", "127.0.0.1"} {
		s.Words = append(s.Words, ragel.Word{ID: ragel.WordID(i + 1), Text: literal, Match: ragel.WordContains, FoldASCII: true})
	}
	for _, suffix := range []string{".local", ".localhost", ".internal", ".nip.io", ".sslip.io", ".xip.io"} {
		s.Words = append(s.Words, ragel.Word{ID: ragel.WordID(len(s.Words) + 1), Class: ScalarDestination, Text: suffix, Match: ragel.WordSuffix, FoldASCII: true})
	}
	s.Words = append(s.Words, ragel.Word{ID: ragel.WordID(len(s.Words) + 1), Class: ScalarDestination, Text: "metadata.goog", Match: ragel.WordExact, FoldASCII: true})
	p, err := ragel.CompileTextPlan(s)
	if err != nil {
		panic(err)
	}
	return p
}()

const TransferPattern = `P[DHCGK]|BAh|UEs|TVq|Tzo|f0V|YTo|Czo|_wE`

const (
	ScalarExec uint64 = 1 << iota
	ScalarBlocked
	ScalarExtraBlocked
	ScalarAction
	ScalarHexWord
	ScalarLettersWord
	ScalarUUIDWord
	ScalarShortZ
)
const (
	ScalarStreamHeader uint64 = 1 << iota
	ScalarCarrierPrefix
)
const (
	DotGap uint8 = iota + 1
	TildeGap
	ColonGap
	PipeGap
)
const (
	HexWordPattern    = "[0-9a-fA-F]+"
	LetterWordPattern = "[a-fA-F]+"
	UUIDPattern       = "[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}"
)

type HTTPScalarPlan struct {
	Text            *ragel.TextPlan
	Wire            *ragel.ASCIIClassifier
	Words           *ragel.WordReduction
	Column, Windows *ragel.FlowPlan
	Index           *ragel.WordPlan
}

func HTTPScalars() HTTPScalarPlan { return httpScalars() }

var httpScalars = sync.OnceValue(func() HTTPScalarPlan {
	t := HTTPWords()
	s := ragel.WordReductionSpec{
		Exact: t.Simple, Decimal: true, URLPreview: true, Sections: encodedSections(),
		Whole: CompileWireForms(ExecExtensions, "(?i:yml|ini|cnf|cfg|xml|php|env|key|pem|sql|log|bak|old|swp|sav|com|net|org|fun|pro|tld|yaml|json|conf|save|toml|goog|live|site|local|tfvars|google|online|sqlite)", "(?i:class|cloud|xhtml|shtml|phtml)", shortActions,
			HexWordPattern, LetterWordPattern, UUIDPattern, ".[zZ]"),
		Prefix: CompileWireForms("(?i:aced)", TransferPattern),
	}
	s.Separators['.'] = DotGap
	s.Separators['~'] = TildeGap
	s.Separators[':'] = ColonGap
	s.Separators['|'] = PipeGap
	b := terminalBinding()
	b.Rollup = nil
	b.Distribution = scalarDistribution(false)
	b.Exact = t.Qualified
	column, err := ragel.CompileFlow(ragel.FlowSchema{Bindings: []ragel.FlowBinding{b}})
	if err != nil {
		panic(err)
	}
	b.Distribution = scalarDistribution(true)
	windows, err := ragel.CompileFlow(ragel.FlowSchema{Bindings: []ragel.FlowBinding{b}})
	if err != nil {
		panic(err)
	}
	return HTTPScalarPlan{Windows: windows, Text: scalarWordPlan, Wire: scalarWireForms, Words: mustHTTPWordReduction(s), Column: column, Index: t.Index}
})
