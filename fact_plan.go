package secvec

import (
	"sync"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
)

// The parser owns the symbols. A consumer may combine these independent
// outputs, but it never reconstructs the input to verify a spelling.
const (
	flowScalar ragel.Role = iota + 1
	flowName
	flowValue
	flowForm
	flowWire
)

const (
	formInteger uint64 = 1 << iota
	formDigest
	formLettersAF
	formUUID
)

const (
	flowBoolean ragel.Class = 1 << iota
	flowDash
	flowCarrier
)

var compiledFieldPlan = sync.OnceValues(compileFieldPlan)

func compileFieldPlan() (*ragel.FlowPlan, error) {
	// One terminal DFA shares the digit prefix between all the numeric,
	// digest and identifier projections. Class bits can overlap.
	forms, err := ragel.CompileASCIIClassifier([]string{
		"[+-]?[0-9]+", "[0-9a-fA-F]+", "[a-fA-F]+",
		"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}",
	}, 128)
	if err != nil {
		return nil, err
	}
	words := fieldplan.Identifiers()
	rollup := compileScalarRollup()
	vocabulary := []ragel.Word{
		{ID: 1, Text: "true", Match: ragel.WordExact, Class: flowBoolean, FoldASCII: true},
		{ID: 2, Text: "false", Match: ragel.WordExact, Class: flowBoolean, FoldASCII: true},
		{ID: 3, Text: "-", Match: ragel.WordPrefix, Class: flowDash},
		{ID: 4, Text: "PD", Match: ragel.WordPrefix, Class: flowCarrier},
		{ID: 5, Text: "PH", Match: ragel.WordPrefix, Class: flowCarrier},
	}
	var bindings []ragel.FlowBinding
	bind := func(part ragel.FlowPart, role ragel.Role) {
		bindings = append(bindings, ragel.FlowBinding{Part: part, Role: role, Forms: forms, WholeWord: words, Rollup: rollup})
	}
	bind(ragel.FlowContent, flowScalar)
	bind(ragel.FlowCookieName, flowName)
	bind(ragel.FlowCookieValue, flowValue)
	bind(ragel.FlowQueryName, flowName)
	bind(ragel.FlowQueryValue, flowValue)
	bind(ragel.FlowFormName, flowForm)
	bind(ragel.FlowFormValue, flowForm)
	bind(ragel.FlowSetCookieName, flowName)
	bind(ragel.FlowSetCookieValue, flowValue)
	bind(ragel.FlowAttributeName, flowName)
	// Protocol fields keep their own spelling. They are never implicitly
	// projected through a parameter decoder.
	for _, part := range []ragel.FlowPart{ragel.FlowMethod, ragel.FlowTarget, ragel.FlowStatusCode, ragel.FlowProtocol, ragel.FlowReason, ragel.FlowHeaderName, ragel.FlowHeaderValue, ragel.FlowAttributeValue, ragel.FlowBody, ragel.FlowOpaque} {
		bindings = append(bindings, ragel.FlowBinding{Part: part, Role: flowWire})
	}
	return ragel.CompileFlow(ragel.FlowSchema{
		Request:  ragel.FlowHTTP{Plan: requestHTTPPlan, Form: entityForm, CaptureBody: true},
		Response: ragel.FlowHTTP{Plan: responseHTTPPlan},
		Grammar: ragel.Schema{Words: vocabulary, Grammar: ragel.Grammar{Triggers: []ragel.Trigger{
			{When: ragel.InRole(flowForm), Enable: ragel.ProjectForm},
			{When: ragel.AnyOf(ragel.InRole(flowValue), ragel.InRole(flowScalar)), Enable: ragel.ProjectPercent},
		}}},
		Bindings: bindings,
	})
}

// scalarClass is deliberately independent of the transport. A value may
// match a terminal form on its decoded view without matching on the wire.
func scalarClass(v ragel.ViewFacts, forms uint64, word ragel.FlowWord) (scalarKind, bool) {
	n := v.Bytes
	if n == 0 || v.Status != 0 {
		return 0, false
	}
	switch {
	case n <= maxPendingDecimal && forms&formInteger != 0:
		return cleanNumber, true
	case n == 36 && forms&formUUID != 0:
		return cleanHex, true
	case (n == 32 || n == 40 || n == 64) && forms&(formDigest|formLettersAF) == formDigest:
		return cleanHex, true
	case n <= 23 && v.Classes&flowDash == 0 && (n < 8 || v.Classes&flowCarrier == 0) &&
		word.Whole && word.Tags&fieldplan.HasLetter != 0 && word.Hits == 0:
		return cleanIdent, true
	}
	return 0, false
}
