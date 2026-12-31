package secvec

import (
	"sync"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
	"github.com/yaklang/secvec/plans"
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

// fullHTTPFieldMask subscribes every HTTP semantic field (path, query, form,
// JSON, cookies, headers, multipart parts, body and opaque regions) to full
// 128d single-pass payload actions in minirehs.
const fullHTTPFieldMask uint64 = 1<<plans.FlowTarget |
	1<<plans.FlowQueryName | 1<<plans.FlowQueryValue |
	1<<plans.FlowFormName | 1<<plans.FlowFormValue |
	1<<plans.FlowJSONName | 1<<plans.FlowJSONString | 1<<plans.FlowJSONLiteral |
	1<<plans.FlowCookieName | 1<<plans.FlowCookieValue |
	1<<plans.FlowSetCookieName | 1<<plans.FlowSetCookieValue |
	1<<plans.FlowHeaderValue |
	1<<plans.FlowPartHeader | 1<<plans.FlowPartData |
	1<<plans.FlowBody | 1<<plans.FlowOpaque

var compiledFullHTTPPlan = sync.OnceValues(func() (*ragel.FlowPlan, error) {
	p, err := compileFieldSources(false, fullHTTPFieldMask, plans.MessageSources())
	if err != nil {
		return nil, err
	}
	columns, e := compiledColumns()
	if e != nil {
		return nil, e
	}
	p, e = columns.Bind(p)
	if e != nil {
		return nil, e
	}
	doc, e := plans.PageLanguage()
	if e != nil {
		return nil, e
	}
	return p.WithValueLanguage(doc)
})

// Exact HTTP method token IDs emitted directly by minirehs on FlowMethod.
const (
	exactMethodGET uint16 = iota + 1
	exactMethodHEAD
	exactMethodOPTIONS
	exactMethodPOST
	exactMethodPUT
	exactMethodPATCH
	exactMethodDELETE
	exactMethodCONNECT
	exactMethodTRACE
	exactMethodTRACK
)

var httpMethodWords = sync.OnceValue(func() *ragel.ExactWords {
	w, err := ragel.CompileExactWords([]string{
		"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE", "CONNECT", "TRACE", "TRACK",
	})
	if err != nil {
		panic(err)
	}
	return w
})

func exactMethodClass(id uint16) plans.MethodClass {
	switch id {
	case exactMethodGET, exactMethodHEAD, exactMethodOPTIONS:
		return plans.MethodRead
	case exactMethodPOST:
		return plans.MethodPost
	case exactMethodPUT:
		return plans.MethodPut
	case exactMethodPATCH:
		return plans.MethodPatch
	case exactMethodDELETE:
		return plans.MethodDelete
	default:
		return plans.MethodUnknown
	}
}

func exactMethodName(id uint16) string {
	switch id {
	case exactMethodGET:
		return "GET"
	case exactMethodHEAD:
		return "HEAD"
	case exactMethodOPTIONS:
		return "OPTIONS"
	case exactMethodPOST:
		return "POST"
	case exactMethodPUT:
		return "PUT"
	case exactMethodPATCH:
		return "PATCH"
	case exactMethodDELETE:
		return "DELETE"
	case exactMethodCONNECT:
		return "CONNECT"
	case exactMethodTRACE:
		return "TRACE"
	case exactMethodTRACK:
		return "TRACK"
	default:
		return ""
	}
}

// Detection always subscribes to original disjoint intervals. In contrast,
// an embedding may deliberately choose a reduced or sampled spelling.
var compiledPayloadDetectPlan = sync.OnceValues(func() (*ragel.PartitionDeliveryPlan, error) {
	action, err := standaloneActions()
	if err != nil {
		return nil, err
	}
	detailed, err := action.plan.WithContent()
	if err != nil {
		return nil, err
	}
	p, err := ragel.CompilePartitionDelivery(vecplan.SectionLayout(), detailed, vecplan.LexicalKeyPlan(), vecplan.DocumentSourceLimit)
	if err != nil {
		return nil, err
	}
	forms, err := DocumentRoleColumns()
	if err != nil {
		return nil, err
	}
	return p.WithSourceForms(forms)
})

func bindFieldPlan(content bool) (*ragel.FlowPlan, error) {
	return compileFieldSubscriptions(content, 0)
}

// Both consumer modes must receive the same field declaration.
var compiledDetectorPlan = compiledFullHTTPPlan

func compileFieldSubscriptions(content bool, selected uint64) (*ragel.FlowPlan, error) {
	return compileFieldSources(content, selected, plans.Sources())
}

func compileFieldSources(content bool, selected uint64, sources []ragel.FlowSource) (*ragel.FlowPlan, error) {
	return bindFieldSources(content, selected, sources, false)
}

var compiledParameterPlan = sync.OnceValues(func() (*ragel.FlowPlan, error) {
	return bindFieldSources(false, fullHTTPFieldMask, plans.ParameterSources(), true)
})

func bindFieldSources(content bool, selected uint64, sources []ragel.FlowSource, parameters bool) (*ragel.FlowPlan, error) {
	var (
		action *payloadActions
		err    error
	)
	if !content && selected != 0 {
		for i := range sources {
			if sources[i].Kind == plans.FlowResponse {
				a, e := ragel.CompileFlowActions(getRulesEngine().http().respProg, ragel.FlowActionSpec{MaxBytes: plans.ResponseSampleBytes, Options: ragel.StreamOptions{SkipLegacyMaterialize: true}})
				if e != nil {
					return nil, e
				}
				sources[i].Envelope = ragel.EnvelopeBinding{Actions: a, Layout: responseColumn, KeyLimit: plans.ResponseKeyBudget}
			}
		}
		action, err = httpPayloadActions()
	} else {
		action, err = standaloneActions()
	}
	if err != nil {
		return nil, err
	}
	payload, err := vecplan.PayloadBinding(action.plan, content)
	if err != nil {
		return nil, err
	}
	null, err := plans.NullToken()
	if err != nil {
		return nil, err
	}
	column := vecplan.TextBinding()
	if !parameters && !content && selected != 0 {
		plans.BindDestinations(sources, selected)
	}
	var bindings []ragel.FlowBinding
	bind := func(part ragel.FlowPart, role ragel.Role) {
		field := column
		if part == ragel.FlowContent {
			field = payload
		} else if selected&(1<<part) != 0 && role != flowWire && part != plans.FlowAttributeName {
			field = payload
			field.Effective = !parameters || !plans.WireParameter(part)
			if !content {
				field.GramSample = nil
				field.RetainSource = field.Effective && plans.KeepSourceActions(part)
				field.OriginalActions = field.Effective && plans.InspectSpelling(part)
				if part == plans.FlowHeaderValue || part == plans.FlowBody || part == plans.FlowOpaque {
					field.Forms = nil
					field.WholeWord = nil
					field.Rollup = nil
				}
			}
			selected &^= 1 << part
		}
		field.Part, field.Role = part, role
		if part == plans.FlowJSONLiteral {
			field.Exact = null
		}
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
	// Protocol fields keep their own spelling. Selected value-carrying
	// protocol parts (target path, header values, body, opaque) opt into
	// full single-pass payload actions when requested by the plan.
	for _, part := range []ragel.FlowPart{plans.FlowMethod, plans.FlowTarget, plans.FlowStatusCode, plans.FlowProtocol, plans.FlowReason, plans.FlowHeaderName, plans.FlowHeaderValue, plans.FlowAttributeValue, plans.FlowBody, plans.FlowOpaque} {
		switch part {
		case plans.FlowStatusCode:
			bindings = append(bindings, ragel.FlowBinding{Part: part, Role: flowWire, Exact: plans.StatusWords()})
		case plans.FlowMethod:
			bindings = append(bindings, ragel.FlowBinding{Part: part, Role: flowWire, Exact: httpMethodWords()})
		case plans.FlowTarget, plans.FlowHeaderValue, plans.FlowBody, plans.FlowOpaque:
			if selected&(1<<part) != 0 {
				bind(part, flowValue)
				continue
			}
			bindings = append(bindings, ragel.FlowBinding{Part: part, Role: flowWire})
		default:
			bindings = append(bindings, ragel.FlowBinding{Part: part, Role: flowWire})
		}
	}
	if selected != 0 {
		return nil, errFieldSubscription
	}
	return ragel.CompileFlow(ragel.FlowSchema{
		Sources:   sources,
		MaxFields: plans.MaxMessageFields,
		Bindings:  bindings,
	})
}
