package plans

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans/cookie"
	"github.com/yaklang/secvec/vecplan"
)

// WireParameter selects occurrence spellings for the dissection API.
// There is no second field pass. Protocol views retain their diagnostics,
// while the model's action stream receives the specified spelling.
func WireParameter(part ragel.FlowPart) bool {
	switch part {
	case FlowCookieValue, FlowQueryValue, FlowFormValue, FlowFormName, FlowJSONString:
		return true
	}
	return false
}

// A JSON null is absence, not a string with four letters.
func NullToken() (*ragel.ExactWords, error) {
	return ragel.CompileExactWords([]string{"null"})
}

// ParameterSources selects the independent occurrence spelling of a
// reserved assignment on the dissection route only. The detector retains
// independent facts for both components.
func ParameterSources() []ragel.FlowSource {
	src := MessageSources()
	for i := range src {
		if src[i].Kind != FlowRequest {
			continue
		}
		src[i].Plan = parameterRequest
		for k := range src[i].Bindings {
			p := &src[i].Bindings[k]
			if p.Role == Path {
				p.Segments = &ragel.PathColumns{Part: ragel.FlowContent, Role: Content, Grammar: vecplan.View(ragel.PercentView), Join: true, Tail: vecplan.PathEmbedded}
			} else if p.Role == FormName {
				p.Suffix = paddedComponent()
			} else if p.Role == CookieName {
				p.List = cookieplan.RankedFields(false)
				p.JoinMatched = true
				p.ReferenceNames = false
			} else if p.Role == CookieValue {
				p.Series = nil
			}
		}
	}
	return src
}
