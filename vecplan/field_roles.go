package vecplan

import (
	"strings"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
)

// Class numbers are shared by the grammar and result projection.
const (
	TextPrototype ragel.Class = 1 << iota
	TextRecordKey
	TextRepeated
	TextKeyPart
	TextScheme
	TextCommand
	TextEnvelope
	TextBinary
	TextTagForm
	TextWordRejected
	TextClassified
	TextFileSuffix
)

type AdmissionGrammar uint8

const (
	AdmissionLabel AdmissionGrammar = iota
	AdmissionRecord
	AdmissionBrand
)

// CompileAdmissionText attaches word classes to a field grammar.
func CompileAdmissionText(kind AdmissionGrammar, forms *ragel.ASCIIClassifier) *ragel.TextPlan {
	s := ragel.TextSpec{Forms: forms}
	add := func(c ragel.Class, mode ragel.WordMatch, fold bool, values ...string) {
		for _, v := range values {
			s.Words = append(s.Words, ragel.Word{ID: ragel.WordID(len(s.Words) + 1), Text: v, Class: c, Match: mode, FoldASCII: fold})
		}
	}
	for _, t := range fieldplan.PrototypeLiterals() {
		add(TextPrototype, ragel.WordContains, true, t.Text)
	}
	switch kind {
	case AdmissionBrand:
		add(TextRepeated, ragel.WordContains, false, "..", "--")
	case AdmissionRecord:
		add(TextRecordKey, ragel.WordContains, true, fieldplan.RecordKeyParts()...)
	default:
		add(TextRepeated, ragel.WordContains, false, "..", "//", "--")
		add(TextKeyPart, ragel.WordContains, true, "eyj")
		add(TextCommand, ragel.WordPrefix, true, "mv ", "cp ", "dd ")
		add(TextScheme, ragel.WordPrefix, true, "http/", "data:", "phar:", "file:", "gopher:", "dict:", "ldap:", "javascript:", "vbscript:")
		add(TextEnvelope, ragel.WordPrefix, true, "eyj", "ro0a", "gasv", "aced", "ac ed", "ac-ed", "ac:ed")
		add(TextBinary, ragel.WordPrefix, false, "PD", "PH", "PC", "PG", "PK", "BAh", "UEs", "TVq", "Tzo", "f0V", "YTo", "Czo", "_wE")
	}
	p, err := ragel.CompileTextPlan(s)
	if err != nil {
		panic(err)
	}
	return p
}

// FoldedMask derives a case-insensitive presence set from the same
// spelling. Non-ASCII bytes and punctuation retain their own positions.
func FoldedMask(m [4]uint64) [4]uint64 {
	const upper uint64 = 0x3ffffff << ('A' - 64)
	m[1] = m[1]&^upper | (m[1]&upper)<<32
	return m
}

// LabelSyntaxBits stores the structural properties of one local spelling.
type LabelSyntaxBits uint8

// LabelViews owns one field. It never borrows a spelling across fields.
type LabelViews [4]LabelSyntaxBits

func (v *LabelViews) Reset() { *v = LabelViews{} }

// Delimiters have distinct roles. Only transport-decoded semicolons with
// alphanumeric neighbours may separate labels. A parenthesized label is
// flat and follows a space. Dollar suffixes have their own alphabet.
const (
	LabelUnquoted LabelSyntaxBits = 1 << iota
	LabelParentheses
	LabelBadSeparator
	LabelDollarWord
	LabelReservedWord
	LabelProjected
)

var labelForms = fieldplan.CompileWireForms(
	`[^"]*`,
	`(?:[^()]| \([A-Za-z ]*\))*`,
	`(?s:;.*|.*;|.*(?:[^A-Za-z0-9];|;[^A-Za-z0-9]).*)`,
)
var labelSuffixes = fieldplan.CompileWireForms(
	`(?:[^$]|\$[A-Za-z0-9_])*`,
	`(?s:.*\$(?i:_get|_post|_request|_cookie|_server|_files|globals|argv|ifs|path).*)`,
)

func (s LabelSyntaxBits) Dollar() bool {
	return s&(LabelDollarWord|LabelReservedWord) == LabelDollarWord
}

// Keys are (wire or normalized, entire value or quote interior). A private
// admission spelling has no owner and cannot populate these four slots.
func (v *LabelViews) Observe(b []byte, decoded, interior bool) LabelSyntaxBits {
	i := 0
	if decoded {
		i = 1
	}
	if interior {
		i += 2
	}
	if v != nil && v[i] != 0 {
		return v[i]
	}
	// High octets are opaque outside the ASCII-only telemetry grammar.
	// They cannot satisfy an identifier next to a dollar or separator.
	body, suffix := labelForms.ClassifyWithOpaque(b, labelSuffixes, 127)
	x := LabelProjected | LabelSyntaxBits(body) | LabelSyntaxBits(suffix)*LabelDollarWord
	if v != nil {
		v[i] = x
	}
	return x
}

// WithFilenameEndings checks the field's exact suffix without multiplying
// the states of its structural DFA. Both observers use the same cursor.
func WithFilenameEndings(forms *ragel.ASCIIClassifier) *ragel.TextPlan {
	spec := ragel.TextSpec{Forms: forms}
	for _, word := range strings.Split(fieldplan.ExecSpellings, "|") {
		spec.Words = append(spec.Words, ragel.Word{ID: ragel.WordID(len(spec.Words) + 1), Match: ragel.WordSuffix, Text: word, Class: TextFileSuffix, FoldASCII: true})
	}
	p, err := ragel.CompileTextPlan(spec)
	if err != nil {
		panic(err)
	}
	return p
}
