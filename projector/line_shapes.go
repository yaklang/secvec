//go:build minirehs_regions

package projector

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/vecplan"
)

type DocumentFacts struct {
	PlainCSV, PlainHeaderBody, PlainKVRecord bool
	HeaderLineCount                          uint16
	PlainHTTPKind                            uint8
	PlainCodeJSExpr, BalancedJSONObj         bool
	HasForbidden, HasProjectPath             bool
}

// Document evaluates the alternative document roles from the same
// immutable structural snapshot. Each role has its own exclusion group.
func Document(x ragel.LineShapeFacts) (f DocumentFacts) {
	f.HasForbidden = x.Terms&(1<<vecplan.ScalarSignalsSeen) != 0
	f.HasProjectPath = x.Terms&(1<<vecplan.ProjectPathsSeen) != 0
	if x.Trimmed < 4 {
		return
	}
	m := x.FoldedMask
	f.BalancedJSONObj = x.BalancedObject
	f.PlainCodeJSExpr = x.BalancedGroup && x.Terms&(1<<vecplan.ScriptEffectsSeen) == 0 &&
		m[0]&(1<<'<') == 0 && m[1]&(1<<(96-64)) == 0
	if !x.Rows {
		return
	}
	if !f.HasForbidden {
		if x.Lead&(1<<vecplan.ResponseLead) != 0 {
			f.PlainHTTPKind = 1
			if x.Trimmed > 12 && x.Sample == '3' {
				f.PlainHTTPKind = 2
			}
		} else if x.Lead&(1<<vecplan.SequenceLead) != 0 && x.Terms&(1<<vecplan.SequenceVersion) != 0 {
			f.PlainHTTPKind = 1
		}
	}
	if m[0]&(1<<'\n') == 0 {
		return
	}
	const linePunctuation = 1<<'<' | 1<<'>' | 1<<'\'' | 1<<';' | 1<<'$'
	const highPunctuation = 1<<(96-64) | 1<<('{'-64) | 1<<('|'-64)
	const pairPunctuation = 1<<'"' | 1<<'(' | 1<<')' | 1<<'?' | 1<<'&' | 1<<'%'
	clean := m[0]&linePunctuation == 0 && m[1]&highPunctuation == 0
	pairs := clean && m[0]&pairPunctuation == 0
	f.PlainCSV = clean && m[0]&(1<<'"') == 0 && x.UniformCommas
	f.PlainKVRecord = pairs && x.Pairs
	f.HeaderLineCount = x.Headers
	f.PlainHeaderBody = pairs && x.PairHeaders && x.Headers >= 1 && x.Headers <= 6 && x.Body
	if f.PlainHTTPKind == 0 {
		return
	}
	const size = 1<<vecplan.CountLabel | 1<<vecplan.TransferLabel
	const unique = size | 1<<vecplan.AddressLabel
	markup := x.Values&(1<<vecplan.MarkupValue) != 0
	if !x.HeaderTokens || x.Headers < 2 || x.BodyLead&(1<<vecplan.NestedMessageLead) != 0 ||
		x.Repeated&unique != 0 || x.Labels&size == size || (!markup && !clean) {
		f.PlainHTTPKind = 0
	} else if markup && f.PlainHTTPKind == 1 && x.Lead&(1<<vecplan.NumberedResponseLead) != 0 && x.Trimmed > 12 && x.Sample == '2' {
		f.PlainHTTPKind = 3
	}
	return
}
