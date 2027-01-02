package vecplan

import "github.com/yaklang/minirehs/ragel"

const (
	spellingSource = iota
	spellingSingle
	spellingDouble
	spellingPlainXML
	spellingSingleXML
	spellingDoubleXML
	spellingPercent
	spellingJoined
	spellingForm
	spellingJoinedForm
)

// ContainerViewMask returns the closed bitmask of LanguagePlan views required
// by the active consumer checks on a track with length n and byte mask m.
func ContainerViewMask(m *[4]uint64, n int, percentEncoded, structureEsc, expression, markupAuth, authority bool) uint16 {
	has := func(c byte) bool { return m[c>>6]&(uint64(1)<<(c&63)) != 0 }
	return ContainerViewMaskExact(m, n, percentEncoded, structureEsc, has('u') || has('U') || has('x') || has('X'), expression, expression && (has('%') || has('+')), markupAuth, authority && has('%'))
}

// ContainerViewMaskExact refines ContainerViewMask using exact resident
// literal-group observations for escaped hex leads (\u/\x), raw vs encoded
// expression openers, and percent-encoded URL schemes (%3a%2f%2f).
func ContainerViewMaskExact(m *[4]uint64, n int, percentEncoded, structureEsc, structureHexEsc, exprRaw, exprEnc, markupAuth, authorityPct bool) uint16 {
	has := func(c byte) bool { return m[c>>6]&(uint64(1)<<(c&63)) != 0 }
	views := uint16(1 << spellingSource)
	if percentEncoded || authorityPct {
		views |= 1 << spellingPercent
	}
	if structureEsc {
		views |= 1 << spellingSingle
		// Double-escape decoding only runs when single-unescaped output is <=1024B.
		// Without \u/\x, byteStringPlan shrinks at most 2:1 (n<=2048); with \u/\x, at most 6:1 (n<=6144).
		canDouble := n <= 2048 || (structureHexEsc && n <= 6144)
		if canDouble {
			views |= 1 << spellingDouble
		}
		if structureHexEsc || (has('<') && has('-')) {
			views |= 1 << spellingSingleXML
			if canDouble {
				views |= 1 << spellingDoubleXML
			}
		}
	}
	if exprRaw {
		views |= 1 << spellingJoined
	}
	if exprEnc {
		views |= 1<<spellingForm | 1<<spellingJoinedForm
	}
	if markupAuth {
		if has('<') && (has('!') || n > declarationWidth) {
			views |= 1 << spellingPlainXML
		}
		if n <= 1024 && has('c') && has('l') && has('s') && has('.') {
			if has('%') {
				views |= 1 << spellingPercent
			}
			if has('\\') {
				views |= 1 << spellingSingle
			}
		}
	}
	return views
}

const tupleLanguage = "\\[[\\x00- ]*\"\\[?[a-zA-Z0-9_$]+(?:[./][a-zA-Z0-9_$]+){2,};?\"[\\x00- ]*,[\\x00- ]*[\\[{]"

const (
	formPHP = 1 << iota
	formTuple
	formElement
	formAttribute
	formLines
	formWordCall
	formCallEnd
	formPrototype
	formCtor
	formProperty
	formTrailer
	formDoubleBinary
	formFramedCall
	formStoppedCall
	formCountedEscaped
)
const (
	headLines = 1 << 24
	// The unwrapped transport admits only the two versioned call
	// prefixes. Decoded spellings can additionally carry version zero.
	headUnversioned = 1 << 9
)

func directSpelling(f ragel.LanguageFacts) bool {
	f.Head &^= headUnversioned
	return binarySpelling(f)
}

func binarySpelling(f ragel.LanguageFacts) bool {
	return f.Bytes >= 6 && (f.Head&(f.Head>>32) != 0 || f.Head&headLines != 0 && f.Forms&formLines != 0)
}

func (c ContainerFacts) PercentEncoded(a ragel.FlowActions, tr ragel.TrackKind) bool {
	f, ok := a.Language(tr, spellingPercent)
	if !ok {
		return true
	}
	return binarySpelling(f) || f.Bytes >= 7 && f.Has(0xac) && f.Has(0xed) && f.Has(0) && f.Has(5) && f.Has('=') || encodedSpan(f)
}

// ContainerLanguages defines alternate spellings of the same record. The
// source and its descendants share a reduction until the first transform.
// Membership bits from separate spellings are never unioned into a record.
func ContainerLanguages(octets *ragel.EscapePlan, percent, form *ragel.PercentPlan) *ragel.LanguagePlan {
	const arg = "[a-zA-Z0-9_.]+\\r*\\n"
	// A subsequent global also owes two complete lines. Before
	// STOP, an unterminated global invalidates the framing even when
	// the bytes between the operands happened to include an opcode.
	const operand = "(?:[^c]|c" + arg + arg + ")*"
	// An instance header invokes its pair immediately. A global header
	// must reach a subsequent invocation before a stop can commit.
	const frame = "[(]?(?:c" + arg + arg + operand + "[Rob]|i" + arg + arg + ")" + operand
	const name = "[A-Za-z_$0-9\\[]+[./][A-Za-z_$0-9]+[./]"
	escape, err := ragel.CompileEscapePlan(ragel.EscapeOptions{Codes: []ragel.EscapeCode{{Code: '_', Value: '_'}, {Code: '#', Value: '#'}}, Hex8: "xX", Hex16: "uU", ByteOnly: true, KeepUnknown: true})
	if err != nil {
		panic(err)
	}
	joined := ragel.TermFold{Quotes: "'\"", Operators: "+~", Escape: escape, Leaders: 4, OctalDigits: 3, OctalMin: 32, OctalMax: 126, OutputLimit: 2048}
	inForm := joined
	inForm.InputLimit = 2048
	scope := ragel.LanguageScope{Begin: [4]uint64{1 << '<'}}
	scope.End[0] = 1<<33 - 1 | 1<<'>' | 1<<'/'
	records := encodedRecords()
	s := ragel.LanguageSpec{
		WordStart: formWordCall, AtStart: formFramedCall | formStoppedCall,
		Counted:    countedClass(),
		Binding:    &ragel.ContinuationReference{Accept: typeElement, Terminal: '>', Self: '/', Quotes: ragel.BuildByteSetMask("'\""), Following: [2]uint64{0, 1 << (detailClose - 64)}, MaxWidth: 4096, MaxOpen: 16},
		FirstAfter: entityExternal | entityParameter | entityEmbedded | entityTwoRefs | entityIndirect,
		Orders: []ragel.FormOrder{
			{First: formWordCall, Last: formCallEnd, Reset: ragel.BuildByteSetMask("c"), Coincident: true, FirstThrough: 512},
		},
		Inline: &ragel.InlineOperands{Lexicon: records.Decode, Views: 1<<spellingSource | 1<<spellingSingle | 1<<spellingDouble, Limit: 1024, Start: ragel.BuildByteSetMask("\x8c")},
		Octets: octetSeries(records.Decode), After: recordContinuations(), Records: records, Scope: &scope, Radix: compactHeader(), Span: addressSpan(), Prefix: transportPrefixes(), Terms: containerMask, MaxStates: 1024, Forms: []string{
			"[oOcC]:[+]?[0-9]{1,5}:\"",
			tupleLanguage,
			"<" + name,
			"=[\\x00- ]*['\"]" + name,
			"[cCi]" + arg + arg,
			"[cC]" + arg + arg + "(?:[pg][0-9]|[qh].|[rj](?s:.{4})|S['\"]|[()VILFNcRt012.P])",
			"[Rob]",
			"\"__proto__\"",
			"\"constructor\"",
			"\"prototype\"",
			"[\\x01-\\x10]\\x00\\x00\\x00GBMB",
			`\\\\[xX](?:00|[0-9a-fA-F]{2}\\\\[xX][0-9a-fA-F]{2})`,
			frame, frame + "[.]",
			"[{;]S:",
		}, Views: []ragel.LanguageView{
			{Escape: octets},
			{Parent: spellingSingle, Escape: octets},
			{DropOpen: "<!--", DropClose: "-->", InputLimit: declarationWidth},
			{Parent: spellingSingle, DropOpen: "<!--", DropClose: "-->"},
			{Parent: spellingDouble, DropOpen: "<!--", DropClose: "-->"},
			{Percent: percent},
			{Fold: &joined},
			{Percent: form},
			{Parent: spellingForm, Fold: &inForm},
		}}
	// Store only class intersections for adjacent header bytes. A
	// matching first octet in the middle of a record is insufficient.
	for i, pair := range [][2]byte{{0xac, 0xed}, {0x80, 1}, {0x80, 2}, {0x80, 3}, {0x80, 4}, {0x80, 5}, {4, 8}, {0, 1}, {0xff, 1}, {'c', 0}, {'c', 1}, {'c', 2}, {'H', 2}, {'H', 1}, {'M', 't'}, {0x1f, 0x8b}} {
		s.Head[0][pair[0]] |= 1 << i
		s.Head[1][pair[1]] |= 1 << (i + 32)
	}
	for i := 0; i < 6; i++ {
		hi := 0x28 + i*16
		s.Head[0][hi] |= 1 << (i + 16)
		for lo := 0; lo < 256; lo++ {
			if lo&32 == 0 && (hi*256+lo)%31 == 0 {
				s.Head[1][lo] |= 1 << (i + 48)
			}
		}
	}
	for _, c := range []byte{'(', 'c', 'i'} {
		s.Head[0][c] |= headLines
	}
	p, err := ragel.CompileLanguages(s)
	if err != nil {
		panic(err)
	}
	return p
}

func xmlNodes(m uint64) bool {
	const object = 1<<conJavaRoot | 1<<conJavaAction | 1<<conJavaBinding
	return m&(1<<conXML) != 0 || m&object == object
}
func xmlSpelling(a ragel.FlowActions, tr ragel.TrackKind, index int) bool {
	f, ok := a.Language(tr, index)
	if !ok {
		return true
	}
	return f.Has('<') && (xmlNodes(f.Terms[0]) || f.Forms&formElement != 0 || f.Forms&formAttribute != 0 && f.Terms[0]&(1<<conClass) != 0)
}

func (c ContainerFacts) escapedText(a ragel.FlowActions, tr ragel.TrackKind) bool {
	f, ok := a.Language(tr, spellingSingle)
	if !ok || f.Bytes > 4096 {
		return true
	}
	xml := spellingSingleXML
	if f.Bytes < f.SourceBytes && f.Bytes <= 1024 && f.Has('\\') {
		g, ok := a.Language(tr, spellingDouble)
		if !ok {
			return true
		}
		if g.Bytes < f.Bytes {
			f, xml = g, spellingDoubleXML
		}
	}
	has := func(i int) bool { return f.Terms[0]&(1<<i) != 0 }
	if has(conType) || has(conPrototype) || has(conConstructor) && has(conProperty) || has(conFactory) || f.Forms&formPHP != 0 || has(conExternal) && has(conSerial) || f.HexRun {
		return true
	}
	if has(conYAML) && (f.Has('.') || has(conRuby) || has(conYAMLBinding) || has(conScriptType)) {
		return true
	}
	if f.Has('[') && f.Has('.') && f.Forms&formTuple != 0 {
		return true
	}
	if f.Has('<') && (xmlNodes(f.Terms[0]) || f.Forms&formElement != 0 || f.Forms&formAttribute != 0 && has(conClass) || has(conComment) && xmlSpelling(a, tr, xml)) {
		return true
	}
	return binarySpelling(f) || f.Has(0x8c) && f.Has(0x93) || f.Has(0xc2) && (f.Has(0xc3) || f.Has(0x80) || f.Has(4) && f.Has(8)) || f.Has('.') && f.Forms&formLines != 0
}

// ExpressionTerms returns an independent vocabulary for the shared projection.
func ExpressionTerms() []string {
	return []string{
		"__class__", "__mro__", "__subclasses__", "__globals__", "__builtins__", "__import__",
		"__init__", "_memberaccess", "allowstaticmethodaccess", "java.lang.runtime", "processbuilder",
		"getruntime()", "forname(", "getclassloader", "freemarker.template.utility.execute",
	}
}
