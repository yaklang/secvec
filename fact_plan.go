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

var compiledFieldPlan = sync.OnceValues(compileFieldPlan)

func compileFieldPlan() (*ragel.FlowPlan, error) {
	columns := fieldplan.ProtocolBook()
	headers, err := columns.BindHeaders(httpplan.RequestHeaderPlan())
	if err != nil {
		return nil, err
	}
	column := fieldplan.ScalarBinding()
	var bindings []ragel.FlowBinding
	bind := func(part ragel.FlowPart, role ragel.Role) {
		column.Part, column.Role = part, role
		bindings = append(bindings, column)
	}
	bind(ragel.FlowContent, flowScalar)
	bind(ragel.FlowCookieName, flowName)
	column.Exact = columns.Dictionary("")
	bind(ragel.FlowCookieValue, flowValue)
	column.Exact = nil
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
		Request:  ragel.FlowHTTP{Plan: httpplan.Request(), Values: headers, Form: httpplan.EntityForm, CaptureBody: true},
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
		Integer: forms&fieldplan.ScalarInteger != 0, Hex: forms&fieldplan.ScalarDigest != 0, LettersAF: forms&fieldplan.ScalarLettersAF != 0, UUID: forms&fieldplan.ScalarUUID != 0,
		LeadingDash: forms&fieldplan.ScalarDash != 0, Carrier: forms&fieldplan.ScalarCarrier != 0,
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
