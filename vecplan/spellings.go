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

const tupleLanguage = "\\[[\\x00- ]*\"\\[?[a-zA-Z0-9_$]+(?:[./][a-zA-Z0-9_$]+){2,};?\"[\\x00- ]*,[\\x00- ]*[\\[{]"

const (
	formPHP = 1 << iota
	formTuple
	formElement
	formAttribute
	formLines
	formHex
)
const headLines = 1 << 24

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
	const name = "[A-Za-z_$0-9\\[]+[./][A-Za-z_$0-9]+[./]"
	var omit [4]uint64
	for _, c := range []byte(" '+~\"\\") {
		omit[c>>6] |= 1 << (c & 63)
	}
	scope := ragel.LanguageScope{Begin: [4]uint64{1 << '<'}}
	scope.End[0] = 1<<33 - 1 | 1<<'>' | 1<<'/'
	s := ragel.LanguageSpec{Records: encodedRecords(), Scope: &scope, Radix: compactHeader(), Span: addressSpan(), Prefix: transportPrefixes(), Terms: containerMask, MaxStates: 1024, Forms: []string{
		"[oOcC]:[+]?[0-9]{1,5}:\"",
		tupleLanguage,
		"<" + name,
		"=[\\x00- ]*['\"]" + name,
		"[cCi]" + arg + arg,
		"[aA][cC][ \\t]*[eE][dD][ \\t]*00[ \\t]*05",
	}, Views: []ragel.LanguageView{
		{Escape: octets},
		{Parent: spellingSingle, Escape: octets},
		{DropOpen: "<!--", DropClose: "-->"},
		{Parent: spellingSingle, DropOpen: "<!--", DropClose: "-->"},
		{Parent: spellingDouble, DropOpen: "<!--", DropClose: "-->"},
		{Percent: percent},
		{Omit: omit},
		{Percent: form},
		{Parent: spellingForm, Omit: omit},
	}}
	// Store only class intersections for adjacent header bytes. A
	// matching first octet in the middle of a record is insufficient.
	for i, pair := range [][2]byte{{0xac, 0xed}, {0x80, 1}, {0x80, 2}, {0x80, 3}, {0x80, 4}, {0x80, 5}, {4, 8}, {0, 1}, {0xff, 1}, {'c', 0}, {'c', 1}, {'c', 2}, {'H', 2}, {'M', 't'}, {0x1f, 0x8b}} {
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
	if has(conType) || has(conPrototype) || has(conConstructor) && has(conProperty) || has(conFactory) || f.Forms&formPHP != 0 || has(conExternal) && has(conSerial) || f.Forms&formHex != 0 {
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

// addressSpan anchors the classifier to each authority. A digit in a
// path, a later URL or an unrelated component must not qualify a host.
// The second result covers special names and reserved service addresses.
// A noncanonical spelling stays undecided for the semantic consumer.
func addressSpan() *ragel.LanguageSpan {
	const part = "(?:0|[1-9][0-9]{0,2})"
	const port = "(?::(?:0|[1-9][0-9]*))?"
	const v4 = "(?:" + part + "[.]){3}" + part + port
	const safe = "[^:@#\\\\]"
	const name = "[^:@#%\\\\]"
	// A textual name cannot become a numeric literal. An invalid
	// triplet aborts the percent decoder for the entire component.
	// High bytes use a distinct class, as numeric scripts are legal.
	const domain = "(?:" + name + "*[^:a-fA-FxX0-9.\\[\\]@#%\\\\\\x01]" + name + "*|[A-Za-z]" + name + "*)(?::" + name + "*)?"
	const badEscape = safe + "*%[a-fA-F0-9]?(?:[^0-9a-fA-F:@#\\\\]" + safe + "*)?"
	d, err := ragel.CompileASCIIClassifier([]string{
		"(?:" + domain + "|" + badEscape + "|" + v4 + ")?",
	}, 512)
	if err != nil {
		panic(err)
	}
	p := &ragel.LanguageSpan{After: 1 << conSchemeID, Whole: d, HighAs: 1}
	p.Stops[0] = 1<<33 - 1
	for _, b := range []byte("/?\"'>") {
		p.Stops[b>>6] |= 1 << (b & 63)
	}
	return p
}

func possibleAddress(a ragel.FlowActions, tr ragel.TrackKind, index int) bool {
	f, ok := a.Language(tr, index)
	if !ok {
		return true
	}
	if f.Span.Count == 0 {
		return false
	}
	return f.Span.All&1 == 0 || f.Span.Terms&(1<<conService) != 0 || index == spellingPercent && f.Bytes > 1024
}

// ExpressionTerms returns an independent vocabulary for the shared projection.
func ExpressionTerms() []string {
	return []string{
		"__class__", "__mro__", "__subclasses__", "__globals__", "__builtins__", "__import__",
		"__init__", "_memberaccess", "allowstaticmethodaccess", "java.lang.runtime", "processbuilder",
		"getruntime()", "forname(", "getclassloader", "freemarker.template.utility.execute",
	}
}
