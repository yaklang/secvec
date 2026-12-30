package secvec

import (
	"sync"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
	"github.com/yaklang/secvec/plans"
	"github.com/yaklang/secvec/projector"
	"github.com/yaklang/secvec/vecplan"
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
	return bindFieldPlan(false)
}

var compiledObservationPlan = sync.OnceValues(func() (*ragel.FlowPlan, error) { return bindFieldPlan(true) })

var compiledPayloadDetectPlan = sync.OnceValues(func() (*ragel.FlowPlan, error) {
	action, err := standaloneActions()
	if err != nil {
		return nil, err
	}
	payload, err := vecplan.PayloadBinding(action.plan, true)
	if err != nil {
		return nil, err
	}
	payload.Part = ragel.FlowContent
	payload.Role = flowScalar
	payload.Phrase = fieldplan.OperandPhrases()
	payload.GramStride = vecplan.LexicalKeyPlan()
	return ragel.CompileFlow(ragel.FlowSchema{
		Sources:   []ragel.FlowSource{plans.PayloadSource()},
		Bindings:  []ragel.FlowBinding{payload},
		MaxFields: 1,
	})
})

func bindFieldPlan(content bool) (*ragel.FlowPlan, error) {
	return compileFieldSubscriptions(content, 0)
}
func compileFieldSubscriptions(content bool, selected uint64) (*ragel.FlowPlan, error) {
	action, err := standaloneActions()
	if err != nil {
		return nil, err
	}
	payload, err := vecplan.PayloadBinding(action.plan, content)
	if err != nil {
		return nil, err
	}
	column := vecplan.TextBinding()
	var bindings []ragel.FlowBinding
	bind := func(part ragel.FlowPart, role ragel.Role) {
		field := column
		if part == ragel.FlowContent {
			field = payload
		} else if selected&(1<<part) != 0 && role != flowWire && part != plans.FlowAttributeName {
			field = payload
			field.Effective = true
			selected &^= 1 << part
		}
		field.Part, field.Role = part, role
		switch part {
		case ragel.FlowContent, plans.FlowCookieValue, plans.FlowQueryValue, plans.FlowFormValue:
			field.Phrase = fieldplan.OperandPhrases()
		}
		bindings = append(bindings, field)
	}
	bind(ragel.FlowContent, flowScalar)
	bind(plans.FlowPartName, flowWire)
	bind(plans.FlowPartData, flowValue)
	bind(plans.FlowPartHeader, flowValue)
	bind(plans.FlowJSONName, flowName)
	bind(plans.FlowJSONString, flowValue)
	bind(plans.FlowJSONLiteral, flowValue)
	bind(plans.FlowCookieName, flowName)
	bind(plans.FlowCookieValue, flowValue)
	bind(plans.FlowQueryName, flowName)
	bind(plans.FlowQueryValue, flowValue)
	bind(plans.FlowFormName, flowForm)
	bind(plans.FlowFormValue, flowForm)
	bind(plans.FlowSetCookieName, flowName)
	bind(plans.FlowSetCookieValue, flowValue)
	bind(plans.FlowAttributeName, flowName)
	// Protocol fields keep their own spelling. They are never implicitly
	// projected through a parameter decoder.
	for _, part := range []ragel.FlowPart{plans.FlowMethod, plans.FlowTarget, plans.FlowStatusCode, plans.FlowProtocol, plans.FlowReason, plans.FlowHeaderName, plans.FlowHeaderValue, plans.FlowAttributeValue, plans.FlowBody, plans.FlowOpaque} {
		if part == plans.FlowBody && selected&(1<<part) != 0 {
			bind(part, flowValue)
			continue
		}
		bindings = append(bindings, ragel.FlowBinding{Part: part, Role: flowWire})
	}
	if selected != 0 {
		return nil, errFieldSubscription
	}
	return ragel.CompileFlow(ragel.FlowSchema{
		Sources:  plans.Sources(),
		Bindings: bindings,
	})
}

func scalarClass(v ragel.ViewFacts, forms uint64, word ragel.FlowWord) (scalarKind, bool) {
	return projector.Classify(v, forms, word)
}
