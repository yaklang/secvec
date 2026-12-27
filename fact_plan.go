package secvec

import (
	"sync"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/cookieplan"
	"github.com/yaklang/secvec/internal/fielddecision"
	"github.com/yaklang/secvec/internal/fieldplan"
	"github.com/yaklang/secvec/internal/httpplan"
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
	formBoolean
	formDash
	formCarrier
	formUnsigned
	formJSONLiteral
	formSerialHeader
)

var compiledFieldPlan = sync.OnceValues(compileFieldPlan)

var terminalBinding = sync.OnceValue(func() ragel.FlowBinding {
	// One terminal DFA shares the digit prefix between all the numeric,
	// digest and identifier projections. Class bits can overlap.
	forms, err := ragel.CompileASCIIClassifier([]string{
		"[+-]?[0-9]+", "[0-9a-fA-F]+", "[a-fA-F]+",
		"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}",
		"[Tt][Rr][Uu][Ee]|[Ff][Aa][Ll][Ss][Ee]", "-[A-Za-z0-9_-]*", "P[DH][A-Za-z0-9_-]*", "[0-9]+", "true|false|null", "[aA][cC][eE][dD][a-fA-F0-9-]*",
	}, 256)
	if err != nil {
		panic(err)
	}
	return ragel.FlowBinding{Part: ragel.FlowContent, Role: flowScalar, Forms: forms, WholeWord: fieldplan.Identifiers(), Rollup: compileScalarRollup()}
})

// Compiling a single terminal never loads the HTTP grammars.
var standaloneColumn = sync.OnceValue(func() *ragel.FlowPlan {
	p, err := ragel.CompileFlow(ragel.FlowSchema{Bindings: []ragel.FlowBinding{terminalBinding()}})
	if err != nil {
		panic(err)
	}
	return p
})

func compileFieldPlan() (*ragel.FlowPlan, error) {
	column := terminalBinding()
	var bindings []ragel.FlowBinding
	bind := func(part ragel.FlowPart, role ragel.Role) {
		column.Part, column.Role = part, role
		bindings = append(bindings, column)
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
		Cookies:  ragel.FlowCookies{Grammar: cookieplan.ScreenFields()},
		Request:  ragel.FlowHTTP{Plan: httpplan.Request(), Form: httpplan.EntityForm, CaptureBody: true},
		Response: ragel.FlowHTTP{Plan: httpplan.Response()},
		Grammar: ragel.Schema{Grammar: ragel.Grammar{Triggers: []ragel.Trigger{
			{When: ragel.InRole(flowForm), Enable: ragel.ProjectForm},
			{When: ragel.AnyOf(ragel.InRole(flowValue), ragel.InRole(flowScalar)), Enable: ragel.ProjectPercent},
		}}},
		Bindings: bindings,
	})
}

// scalarClass is deliberately independent of the transport. A value may
// match a terminal form on its decoded view without matching on the wire.
func scalarClass(v ragel.ViewFacts, forms uint64, word ragel.FlowWord) (scalarKind, bool) {
	if v.Status != 0 {
		return 0, false
	}
	return fielddecision.Scalar(fielddecision.ScalarFacts{
		Width:   v.Bytes,
		Integer: forms&formInteger != 0, Hex: forms&formDigest != 0, LettersAF: forms&formLettersAF != 0, UUID: forms&formUUID != 0,
		LeadingDash: forms&formDash != 0, Carrier: forms&formCarrier != 0,
		WholeWord: word.Whole, HasLetter: word.Tags&fieldplan.HasLetter != 0, Rejected: word.Hits != 0,
	})
}

// mustFieldPlan is initialized once, independently of any model or scanner.
func mustFieldPlan() *ragel.FlowPlan {
	p, err := compiledFieldPlan()
	if err != nil {
		panic(err)
	}
	return p
}
