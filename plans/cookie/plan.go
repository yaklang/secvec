// Package cookieplan compiles the shared request Cookie grammar.
// Classifiers are immutable. Dictionary accessors return caller-owned copies.
package cookieplan

import (
	"regexp"
	"strings"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
)

const (
	Terminal ragel.FactID = iota + 1
	CompoundCue
	Simple
	Delay
	Joined
	Staged
	Redirect
	Launch
	PrefixedJoin
	Wrapper
	Ping
	Transfer
	DynamicHead
	Nice
	Buffer
	Lock
	Make
	Script
	Parallel
	Detached
	JoinName
	JoinBalanced
	JoinInert
	HostComplete
	HostLetter
	HostIPv4
	ReferenceComplete
	cookieNiceBody
	cookieBufferBody
	cookieLockBody
	MakeBody
	cookieScriptBody
	cookieParallelBody
	cookieDetachedBody
)

// The first separator in programWord is SP or HTAB. trimScalar applies
// only to the remaining operands. The operation field uses SP and HTAB throughout.
const (
	fragmentLaunchHead = `[A-Za-z_/][^\x00-\x20\x7f|&'"#\x60]*[ \t]`
	FragmentTrim       = `[\x09-\x0d ]*`
	fragmentGap        = `[ \t]` + FragmentTrim
	fragmentBin        = fieldplan.ProgramPrefix
	fragmentFile       = fieldplan.FilePattern
	fragmentStageFile  = fieldplan.StagedFilePattern
	fragmentSimple     = fieldplan.SimpleOperation
	fragmentLetterRun  = `[A-Za-z'"]`
	fragmentQuotedPart = `(?:'[A-Za-z]*'|"[A-Za-z]*")`
	fragmentJoinedWord = `(?:` + fragmentLetterRun + "+" + fragmentQuotedPart + fragmentLetterRun + "*|" + fragmentQuotedPart + fragmentLetterRun + "+)"

	// One leading '|' and/or a leading eval word can trim the remainder.
	// A semicolon already ended this Cookie fragment.
	fragmentJoinPrefix = `(?:\|` + FragmentTrim + `(?:eval` + fragmentGap + `)?|eval` + fragmentGap + `)`

	// A pair containing '=' cannot commit as an orphan. That excludes
	// assignment operands; all remaining stagedMutation shapes are regular.
	FragmentCopyArgs     = fragmentGap + `(?:` + fragmentStageFile + fragmentGap + fragmentFile + `|` + fragmentFile + fragmentGap + fragmentStageFile + `)`
	FragmentChangeArgs   = fragmentGap + `(?:-[A-Za-z]{1,5}` + fragmentGap + `)?` + fragmentStageFile
	fragmentStage        = fragmentBin + `(?:(?:mv|cp)` + FragmentCopyArgs + `|(?:touch|mkdir|rmdir|rm)` + FragmentChangeArgs + `)` + FragmentTrim
	FragmentRedirectTail = FragmentTrim + `>` + FragmentTrim + fragmentStageFile + FragmentTrim
	fragmentRedirect     = FragmentTrim + fragmentSimple + FragmentRedirectTail

	// Only these classes survive arbitrary (including non-ASCII) suffixes.
	Prefixes = LinkedPrefix | 1<<(Launch-Simple) | 1<<(Wrapper-Simple) | 1<<(Ping-Simple) | 1<<(Transfer-Simple) | 1<<(DynamicHead-Simple) |
		((1<<(Detached-Nice+1))-1)<<(Nice-Simple)
)

var fragmentForms = compileCookiePrimary(
	fragmentSimple,
	`sleep`+fragmentGap+`[0-9]+`+FragmentTrim,
	fragmentJoinedWord,
	fragmentStage,
	fragmentRedirect,
	// A first '|' or '&' cannot finish launchProgram: no pipe has
	// been opened and downloadPipe needs a prior operand. Before the
	// first gap, step rejects quotes (no assignment), '#' and backticks.
	// The remaining operand is deliberately opaque to this prefix.
	fragmentLaunchHead,
	fragmentJoinPrefix+fragmentJoinedWord+FragmentTrim,
	fragmentBin+`(?:nice|stdbuf|flock|make|script|ssh|parallel|nohup)[ \t]`,
	`(?i:ping)[ \t]`,
	`\$?\{`+fragmentBin+`(?:curl|wget),`,
	// Never exclude paths, versioned interpreters or native extensions.
	`(?:/(?:usr/)?bin/|[A-Za-z]:[/\\]|(?:pypy|python|perl)[0-9][0-9.]*[ \t]|(?i:[a-z0-9]+\.exe)[ \t])`,
	fragmentBin+`nice[ \t]`, fragmentBin+`stdbuf[ \t]`, fragmentBin+`flock[ \t]`, fragmentBin+`make[ \t]`,
	fragmentBin+`script[ \t]`, fragmentBin+`parallel[ \t]`, fragmentBin+`nohup[ \t]`,
)

// A fragment can acquire a terminal role only after a real delimiter.
// The grammar excludes key/value pairs, including a value containing
// these same bytes. The result is only a prerequisite for shell syntax.
func cookieFragmentSchema() ragel.Schema {
	const (
		terminal ragel.Class = 1 << iota
		compound
		redirect
		path
		comma
		open
		closeList
	)
	return ragel.Schema{
		Words: []ragel.Word{
			{ID: 1, Text: " ", Match: ragel.WordContains, Class: terminal | compound},
			{ID: 2, Text: "\t", Match: ragel.WordContains, Class: terminal | compound},
			{ID: 3, Text: "whoami", Match: ragel.WordExact, Class: terminal},
			{ID: 4, Text: "printenv", Match: ragel.WordExact, Class: terminal},
			// A bare word cannot complete an unwrapped launch at EOF.
			// '=' and ';' are framing. Preserve the remaining separators.
			{ID: 5, Text: "|", Match: ragel.WordContains, Class: compound},
			{ID: 6, Text: "&", Match: ragel.WordContains, Class: compound},
			{ID: 7, Text: ">", Match: ragel.WordContains, Class: redirect},
			{ID: 8, Text: "/", Match: ragel.WordContains, Class: path},
			{ID: 9, Text: ",", Match: ragel.WordContains, Class: comma},
			{ID: 10, Text: "{", Match: ragel.WordPrefix, Class: open},
			{ID: 11, Text: "${", Match: ragel.WordPrefix, Class: open},
			{ID: 12, Text: "}", Match: ragel.WordSuffix, Class: closeList},
		},
		Grammar: ragel.Grammar{Rules: []ragel.Production{
			ragel.When(Terminal, ragel.AllOf(ragel.InRole(ragel.ListLaterFragment), ragel.HasClass(terminal))),
			ragel.When(CompoundCue, ragel.AllOf(ragel.InRole(ragel.ListLaterFragment), ragel.AnyOf(
				ragel.HasClass(compound),
				ragel.AllOf(ragel.HasClass(redirect), ragel.HasClass(path)),
				ragel.AllOf(ragel.HasClass(open), ragel.HasClass(comma), ragel.HasClass(closeList)),
			))),
		}},
	}
}

// Both marker classes veto the same admission rule. The separate space
// output is the sole trigger for identifier-word evidence in that rule.
var cookieObjectForms = func() *ragel.ASCIIClassifier {
	parts := []string{fieldplan.PrototypePattern()}
	for _, part := range fieldplan.RecordKeyParts() {
		parts = append(parts, regexp.QuoteMeta(part))
	}
	return fieldplan.CompileWireForms("(?si:.*(?:"+strings.Join(parts, "|")+").*)", "(?s:.* .*)")
}()

func FieldSchema(screen bool) ragel.ListSchema {
	spec := ragel.ListSpec{
		Syntax:       Syntax(),
		NameContains: fieldplan.CommonNameWords(),
		NameSpecial:  " \t/%<>'\"\x60\x24{}()|\\",
		NameExact:    fieldplan.CommonReserved(),
		BarePrefixes: []string{"host", "set-cookie", "location", "transfer-encoding", "content-length"},
	}
	if screen {
		spec.Objects = fieldplan.ObjectAssignments()
		spec.Forms = forms
		spec.MaxValueBytes = 2048
		spec.MaxFormBytes = spec.MaxValueBytes
	}
	schema := ragel.ListSchema{Fields: spec, TrimRecordPadding: true}
	if screen {
		schema.Fragment = cookieFragmentSchema()
	} else {
		schema.ExtraForms = overflowCookieValue
		schema.MaxExtraBytes = 128
	}
	return schema
}

func compileCookieFields(screen bool, detail bool) *ragel.ListProgram {
	schema := FieldSchema(screen)
	if screen && !detail {
		// The vector subscriber consumes key identity, exact values and
		// fragment evidence, but not the independent ListValue output.
		spec := &schema.Fields
		spec.Forms, spec.Objects = nil, nil
		spec.MaxFormBytes, spec.MaxValueBytes = 0, 0
	}
	var p *ragel.ListProgram
	var err error
	if screen {
		p, err = ragel.CompileListNamesWithFragmentDetail(schema, cookieNameBindings, ragel.ListFragmentPlan{
			Forms: fragmentForms, First: Simple, Prefixes: Prefixes,
			ContinueAfter: " \t\r\n\v\f'\"|>,",
		}, cookieFragmentDetail(), DetailGuard)
		if err == nil {
			p, err = p.WithFragmentPrefixFilter(LaunchPrefixes())
		}
		if err == nil {
			p, err = p.WithFragmentPrefixLimit(ragel.ListPrefixLimit{On: Redirect, Separator: '>', Trim: " \t\r\n\v\f", MaxBytes: 128})
		}
		if err == nil {
			p, err = p.WithStreamingFragmentComparison(LinkedOperands(), Suffixes()...)
		}
		if err == nil {
			p, err = p.WithFragmentPhrases(fieldplan.OperandPhrases())
		}
		if detail && err == nil {
			p, err = p.WithObjectForms(cookieObjectForms)
		}
		if detail && err == nil {
			p, err = p.WithValueContains(uint64(FormContainsKey), fieldplan.PrototypeTerms()...)
		}
		if detail && err == nil {
			p, err = p.WithValueWindows(windows)
		}
		if err == nil {
			p, err = p.WithValueDictionary(fieldplan.ProtocolBook().Dictionary(""))
		}
	} else {
		p, err = ragel.CompileListNames(schema, fieldplan.BindingKeys())
	}
	if err != nil {
		panic(err)
	}
	p, err = p.WithAdditionalNameForms(fieldplan.SupplementalForms())
	if err != nil {
		panic(err)
	}
	return p.WithNameSketch("K:")
}

// Each word belongs to its original case policy. windows cease on a
// dead prefix and never inspect positions past the actual value.
const (
	HeadKnown = 1 << iota
	Envelope
	Open
	PercentOpen
	TokenHead
	Serialization
	EscapeHead
	NumberLead
	HexOctet
	Quartet
	TransferPreview
	HexDigit
	FileClass
)

const SerialPattern = `(?i:eyj|ro0a|gasv|aced|ac[ :\-]ed)`
const OtherPattern = fieldplan.TransferPattern

const PaddingPattern = paddedPart + `(?:~` + paddedPart + `)*`
const SensorPattern = `[[:xdigit:]]{16,64}~` + paddedPart + `(?:[~|]` + paddedPart + `)*`
const ExcludedPattern = `[/PgGyYrR-]`
const EscapePattern = `\+A|%2[Bb]`

var positionForm = fieldplan.CompileWireForms(`u`)

var windows = func() *ragel.FieldWindows {
	head, err := fieldplan.CompileWireForms(
		SerialPattern, OtherPattern, ExcludedPattern, `[{%]`,
		`(?s:.)`, `eyJ`, `[\{\[]`, `%[57][Bb]`, `[G_]`, EscapePattern, `[0-9]`, `[2367]`,
	).WithOutputs(
		uint64(FormTransferPrefix)|uint64(Serialization)<<16, uint64(FormTransferPrefix), uint64(FormExcludedHead), uint64(FormObjectHead),
		uint64(HeadKnown)<<16, uint64(Envelope)<<16, uint64(Open)<<16, uint64(PercentOpen)<<16,
		uint64(TokenHead)<<16, uint64(EscapeHead)<<16, uint64(NumberLead)<<16, uint64(HexDigit)<<16,
	)
	if err != nil {
		panic(err)
	}
	prefix, err := fieldplan.ScalarTransfers().CompilePrefix(ragel.TransferPrefix{
		Hex: uint64(HexOctet) << 16, Base64: uint64(Quartet) << 16, Preview: uint64(TransferPreview) << 16,
	}, 1024)
	if err != nil {
		panic(err)
	}
	head, err = ragel.JoinASCIIClassifiers(head, prefix, 1024)
	if err != nil {
		panic(err)
	}
	delayed := positionForm
	plan, err := ragel.CompileFieldWindows(
		ragel.FieldWindow{Start: 0, Width: 8, Classifier: head},
		ragel.FieldWindow{Start: 257, Width: 1, Classifier: delayed, Shift: 14},
	)
	if err != nil {
		panic(err)
	}
	return plan
}()

var fields, screenFields = compileCookieFields(false, false), compileCookieFields(true, true)

// ProjectionFields declares the list products needed for the HTTP model.
// Use ScreenFields to also observe the independent raw value classifiers.
func ProjectionFields() *ragel.ListProgram { return compileCookieFields(true, false) }

// DetectorFields compiles the minimal list framing and exact protocol value
// dictionary needed by the internal HTTP detector without unsubscribed
// fragment classifiers, phrases, name patterns, or sketches.
func DetectorFields() *ragel.ListProgram {
	schema := ragel.ListSchema{
		Fields: ragel.ListSpec{
			Syntax: Syntax(),
		},
		TrimRecordPadding: true,
	}
	p, err := ragel.CompileListSchema(schema)
	if err != nil {
		panic(err)
	}
	p, err = p.WithValueDictionary(fieldplan.ProtocolBook().Dictionary(""))
	if err != nil {
		panic(err)
	}
	return p
}

// The value recognizer retains its 2048-byte admission budget. The
// independent role subscription also covers assigned names, whole
// pairs and fragments through the wider role limit.
const RoleFormLimit = 4096

var rankedFields, rankedScreen = ranked(fields), ranked(screenFields)

func ranked(g *ragel.ListProgram) *ragel.ListProgram {
	q, err := g.WithMemberForms(screenFields, RoleFormLimit)
	if err != nil {
		panic(err)
	}
	return q
}

func RankedFields(screen bool) *ragel.ListProgram {
	if screen {
		return rankedScreen
	}
	return rankedFields
}

var overflowCookieValue = func() *ragel.ASCIIClassifier {
	p, err := ragel.CompileASCIIClassifier([]string{
		"[a-zA-Z0-9_.:+/=~-]+",
		".*(?:\\.\\.|//|gASV|rO0AB).*",
	}, 128)
	if err != nil {
		panic(err)
	}
	return p
}()

// The low word is the grammar's stable output layout. Wire, normalized
// and interior spellings have independent facts. The last bit marks a
// complete projection. Keep the object and position slots in this order.
const (
	FormAnalytics uint16 = 1 << iota
	FormFBDot
	FormQuotedHex
	FormHexParts
	FormKeyHex
	FormPadded
	FormSensor
	FormNumericMap
	FormLabelDollar
	FormDelimited
	FormContainsKey
	FormTransferPrefix
	FormExcludedHead
	FormObjectHead
	FormExcludedPosition
	FormComplete
)

// Zero, one or two terminal padding bytes per token. Separators are
// grammatical boundaries, including the empty token at either end.
const paddedPart = `[a-zA-Z0-9+/_-]*={0,2}`

// Field punctuation can be percent spelled independently. An empty nested
// value must use the same spelling for both delimiters. Keys and digits
// stay on the original track. The map grammar does not consume whitespace.
const (
	mapQuote        = `(?:"|%22)`
	mapIntegerEntry = mapQuote + `[A-Za-z0-9_-]{1,64}` + mapQuote + `(?::|%3[Aa])(?:[0-9]{1,16}|\{\}|\[\]|%7[Bb]%7[Dd]|%5[Bb]%5[Dd])`
	numericMap      = `(?:\{|%7[Bb])` + mapIntegerEntry + `(?:(?:,|%2[Cc])` + mapIntegerEntry + `)*(?:\}|%7[Dd])`
)

// The slash is permitted only when escaped. Each item owns its
// punctuation and word boundaries in the decoded view.
var parts = func() *ragel.SegmentPlan {
	p, err := ragel.CompileSegmentPlan(ragel.SegmentSpec{
		Alphabet:   "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_-./",
		Separators: "|", Escaped: "|/", EscapedOnly: "/",
		NotFirst: "./", NotLast: ".", NoRepeat: "./",
		MinItems: 2, MaxItems: 17, MaxWidth: 64, Literals: fieldplan.PrototypeOnly(),
	})
	if err != nil {
		panic(err)
	}
	return p
}()

// Compile a necessary wire shape from the same declaration as the
// decoded list. It can veto activation but never certify a value.
var cookieListWire = func() string {
	pat, ok := parts.WirePattern()
	if !ok {
		panic("secvec: cookie list requires an ASCII wire grammar")
	}
	return pat
}()

var cookieSpellingForms = fieldplan.CompileBoundedWireForms(544,
	`G[AS][12]\.[0-9]+(?:\.[0-9]+)*`,
	`fb\.[0-9]{2,}(?:\.[0-9]+)*`,
	`"[a-zA-Z0-9_-]{1,24}=[[:xdigit:]-]+"`,
	`[[:xdigit:]-]{1,40}(?:\|[[:xdigit:]-]{1,40})+`,
	`[a-zA-Z0-9+/_-]{16,}(?i:\?key=|%3fkey%3d)[[:xdigit:]]{16,64}`,
	PaddingPattern,
	SensorPattern,
	numericMap,
	`[a-zA-Z0-9_-](?:[a-zA-Z0-9_-]|\$[a-z0-9])*`,
	cookieListWire,
)

// The terminal label is part of the spelling, not a prefix. Its
// accepting state is read at the committed value cut, before the next
// separator. Other alphabets retain independent path semantics.
var forms = func() *ragel.ASCIIClassifier {
	suffix, err := fieldplan.CompileWireForms("[A-Za-z0-9_.-]*\\.(?:" + fieldplan.ExecExtensions + "|" + fieldplan.TailExtensions + ")").WithOutputs(uint64(FileClass) << 16)
	if err != nil {
		panic(err)
	}
	plan, err := ragel.JoinASCIIClassifiers(cookieSpellingForms, suffix, 1024)
	if err != nil {
		panic(err)
	}
	return plan
}()

func Forms() *ragel.ASCIIClassifier { return forms }

func FragmentForms() *ragel.ASCIIClassifier { return fragmentForms }

func PositionForm() *ragel.ASCIIClassifier { return positionForm }

func Windows() *ragel.FieldWindows { return windows }

func Fields() *ragel.ListProgram { return fields }

func ScreenFields() *ragel.ListProgram { return screenFields }

func OverflowCookieValue() *ragel.ASCIIClassifier { return overflowCookieValue }

func Parts() *ragel.SegmentPlan { return parts }
