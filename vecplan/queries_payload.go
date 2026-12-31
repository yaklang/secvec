package vecplan

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
)

// A read statement and a filtered read are separate closed productions.
// Numeric constants, arbitrary expressions and reserved truth values
// cannot substitute for the left operand of a filter.
const (
	UnfilteredRead uint64 = 1 << iota
	FilteredRead
	ReservedReadOperand
)
const (
	readName      = `[A-Za-z_][A-Za-z0-9_]*`
	readSpace     = `[ \t\r\n]+`
	readGap       = `[ \t\r\n]*`
	readColumns   = `(` + readName + `(` + readGap + `,` + readGap + readName + `)*|(?i:count)\([*]\))`
	readStart     = `(?i:select)` + readSpace + readColumns + readSpace + `(?i:from)` + readSpace + readName
	readTail      = `(` + readSpace + `(?i:order)` + readSpace + `(?i:by)` + readSpace + readName + `(` + readSpace + `(?i:asc|desc))?)?` + readGap + `;?`
	readValue     = `(-?[0-9]+([.][0-9]+)?|'[A-Za-z0-9_ -]+')`
	readWhere     = readStart + readSpace + `(?i:where)` + readSpace
	readCondition = `(` + readGap + `(<|<=|=|<>|!=|>|>=)` + readGap + readValue + `|` + readSpace + `(?i:between)` + readSpace + readValue + readSpace + `(?i:and)` + readSpace + readValue + `)`
)

var readPlan = fieldplan.CompileWireForms(readStart+readTail, readWhere+readName+readCondition+readTail, readWhere+`(?i:null|true|false)`+readCondition+readTail)

type ReadForms uint64

func ReadStatementForms() *ragel.ASCIIClassifier { return readPlan }
func (f ReadForms) Accept(filtered bool) bool {
	roles := uint64(f)
	return roles&ReservedReadOperand == 0 && (roles&UnfilteredRead != 0 || filtered && roles&FilteredRead != 0)
}

// Relations span a single spelling. Anchor both ends so adjacent paths,
// tags and calls cannot contribute an operand to a different structure.
const (
	RelativeSystemPath uint64 = 1 << iota
	SymbolicScript
	StyleExpressionCall
)
const (
	pathSeparator = `[/\\]`
	systemFile    = `(?i:etc[/\\](passwd|shadow|group|hosts|crontab)|proc[/\\](self|[0-9]+)[/\\](environ|cmdline)|windows[/\\](win[.]ini|system[.]ini))`
	symbolTerm    = `[!+]*\[\]([!+]+\[\])+`
	styleCall     = `(?i:expression)` + readGap + `\(` + readGap + `(?i:alert|prompt|confirm|eval|fetch|open|settimeout|setinterval)` + readGap + `\(` + readGap + `([0-9]+|` + readName + `)?` + readGap + `\)` + readGap + `\)`
	styleValue    = `(` + readName + readGap + `:` + readGap + `)?` + styleCall + `;?`
)

var scopedRelations = trackForms(fieldplan.CompileWireForms(
	`([.][.]`+pathSeparator+`)+`+systemFile,
	`(?i:<script)`+readGap+`>`+readGap+`\(`+symbolTerm+`\)`+readGap+`(?i:</script>)`,
	`<`+readName+readSpace+`(?i:style)`+readGap+`=`+readGap+`("`+styleValue+`"|'`+styleValue+`')`+readGap+`/?>`,
), completeTracks, 0)

func ScopedRelations() *ragel.TrackClassifier { return scopedRelations }

// Short text and a version-like product have different admission
// envelopes. Preserve residual '%' spelling only at a terminal boundary.
const (
	ColumnProduct uint64 = 1 << iota
	ColumnLiteralPercent
	ColumnUnsafeEscape
	ColumnRecordType
	ColumnJump
)

func MorphologyForms(limit int) (*ragel.ColumnForms, error) {
	const ordinary = `[^%\x00-\x1f\x7f]`
	const pct = `%(25)*(0[0aAdD]|7[fF]|2[3eE]|5[cC]|[89a-fA-F][0-9a-fA-F])`
	const escape = `%(2[0-46-9a-fA-F]|[3-6][0-9a-fA-F]|7[0-9a-eA-E])`
	const tail = `(%(25)?.?)?`
	return ragel.CompileColumnForms(ragel.ColumnFormsSpec{Limit: limit, Forms: []string{
		`[A-Za-z0-9._-]+`,
		`(` + ordinary + `|` + escape + `)*` + tail,
		`(?s:.*` + pct + `.*)`,
		`(?is:.*("@(type|class)"|%22(%40|@)(type|class)%22).*?)`,
		`(?is:.*([?&]|%3[fF]|%26)(goto|return|return_to|redirect|redirect_uri|url|destination|next)(=|%3d).*)`,
	}})
}
