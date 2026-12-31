package vecplan

import (
	"github.com/yaklang/minirehs/ragel"
	"sync"
)

var reportKeys = func() *ragel.FoldedTokenPlan {
	var table [256]byte
	for b := byte('a'); b <= 'z'; b++ {
		table[b] = b
		table[b-'a'+'A'] = b
	}
	for b := byte('0'); b <= '9'; b++ {
		table[b] = b
	}
	table['_'] = '_'
	return ragel.CompileFoldedTokenPlan('=', table, "")
}()

func ReportNameEvidence(name string) ragel.FoldedTokenSummary {
	return reportKeys.SummarizeToken(name, 64)
}

// The report grammar allows numeric operands but each computation must
// reference a column. Separate leading constants so the first column is
// mandatory even when there is a nonempty list of arguments.
var reportForms = sync.OnceValues(func() (*ragel.ASCIIClassifier, error) {
	const column = "[a-z][a-z0-9_]{0,62}"
	const sep = " *, *"
	const operands = "(?:[0-9]+" + sep + ")*" + column + "(?:" + sep + "(?:" + column + "|[0-9]+))*"
	const operation = "(?:abs|ceil|ceiling|floor|round|trunc|avg|min|max|sum|count|stddev|variance|coalesce|lower|upper|length)"
	const term = operation + "[(] *" + operands + " *[)](?: +as +" + column + ")?"
	const report = "(?i:select +" + term + "(?:" + sep + term + ")* +from +" + column + "(?: *;)?)"
	return ragel.CompileASCIIClassifier([]string{report}, 1024)
})

func ReportForms() (*ragel.ASCIIClassifier, error) { return reportForms() }

// Transfer-specific syntax shares the argument lexicon, but is not
// allowed to change its output or consume a second view.
var recordForms = sync.OnceValues(func() (*ragel.ASCIIClassifier, error) {
	return ragel.CompileASCIIClassifier([]string{"(?i:(?:https?:)?//[a-z0-9.-]+(?::[0-9]+)?(?:/[^ \\t\\r\\n]*)?)"}, 256)
})

func HistoryForms() (*ragel.ASCIIClassifier, error) { return recordForms() }
