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
	return compileFieldSubscriptions(false, fullHTTPFieldMask)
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

var compiledDetectorPlan = sync.OnceValues(func() (*ragel.FlowPlan, error) {
	return compileFieldSources(false, fullHTTPFieldMask, plans.DetectorSources(), true)
})

func compileFieldSubscriptions(content bool, selected uint64) (*ragel.FlowPlan, error) {
	return compileFieldSources(content, selected, plans.Sources(), false)
}

func compileFieldSources(content bool, selected uint64, sources []ragel.FlowSource, detector bool) (*ragel.FlowPlan, error) {
	var (
		action *payloadActions
		err    error
	)
	if !content && selected != 0 {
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
	column := vecplan.TextBinding()
	var detTerm ragel.FlowBinding
	if detector {
		detTerm = vecplan.DetectorTextBinding()
	}
	var bindings []ragel.FlowBinding
	bind := func(part ragel.FlowPart, role ragel.Role) {
		field := column
		if part == ragel.FlowContent {
			field = payload
		} else if selected&(1<<part) != 0 && role != flowWire && part != plans.FlowAttributeName {
			field = payload
			field.Effective = true
			if detector {
				field.EffectiveOnly = true
				switch part {
				case plans.FlowTarget, plans.FlowHeaderValue,
					plans.FlowCookieName, plans.FlowCookieValue,
					plans.FlowSetCookieName, plans.FlowSetCookieValue,
					plans.FlowQueryName, plans.FlowFormName, plans.FlowJSONName,
					plans.FlowJSONLiteral, plans.FlowPartHeader:
					field.SkipSubMachines |= 1 << action.subs.morphemeIsland
				}
				switch part {
				case plans.FlowQueryName, plans.FlowFormName, plans.FlowCookieName,
					plans.FlowJSONName, plans.FlowJSONLiteral,
					plans.FlowSetCookieName, plans.FlowSetCookieValue:
					field.SkipSubMachines |= (1 << action.subs.structCold) | (1 << action.subs.wireB64Cold)
				}
			}
			if !content {
				field.GramSample = nil
				if part == plans.FlowHeaderValue || part == plans.FlowBody || part == plans.FlowOpaque || (detector && part == plans.FlowTarget) {
					field.Forms = nil
					field.WholeWord = nil
					field.Rollup = nil
				} else if detector {
					field.Forms = detTerm.Forms
					field.WholeWord = detTerm.WholeWord
					field.Rollup = detTerm.Rollup
				}
			}
			selected &^= 1 << part
		}
		field.Part, field.Role = part, role
		if !detector {
			switch part {
			case ragel.FlowContent, plans.FlowCookieValue, plans.FlowQueryValue, plans.FlowFormValue:
				field.Phrase = fieldplan.OperandPhrases()
			}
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
	schema := ragel.FlowSchema{
		Sources:  sources,
		Bindings: bindings,
	}
	if detector && action != nil {
		schema.MaxFields = 8192
		dropReject := action.classicalAndHexMask
		if fid := action.flags.morphTrailingDotJWT; int(fid>>6) < ragel.FlagWords {
			dropReject[fid>>6] |= uint64(1) << (fid & 63)
		}
		schema.Kernel = &ragel.PacketKernelOptions{
			DropPropertyRoles: droppedTransportHeaderRoles(),
			ZeroAllowFlags:    &action.passiveFlags,
			DropRejectFlags:   &dropReject,
			ZeroCheckRegs: []ragel.RegID{
				action.regs.regexRuleScore, action.regs.cfgLogScore, action.regs.scriptEnd,
				action.regs.attributeEnd, action.regs.scalarLaunch,
				action.regs.scalarProofBehavior, action.regs.scalarNavBehavior, action.regs.uriDestDomain,
				action.regs.morphemeDecision, action.regs.structColdBehavior,
				action.regs.obfSSRFRisk, action.regs.obfRedirRisk,
				action.regs.bareOpenRedirScore, action.regs.ctxOpenRedirNoCanaryScore, action.regs.ctxOpenRedirWithCanaryScore,
			},
			ZeroAllowSlots: []ragel.SlotID{
				action.slots.jsIdioms,
				action.slots.semiCommaExtra,
				action.slots.displayBalance,
			},
			ZeroCaptureSlots: []ragel.SlotID{
				action.slots.jsIdioms,
				action.slots.semiCommaExtra,
				action.slots.displayBalance,
			},
			ZeroB64ObserveMask:   &[4]uint64{0, uint64(1) << ('\\' - 64), 0, 0},
			RegionEOFRegs:        []ragel.RegID{action.regs.uriAuthorityEnd, action.regs.uriAuthorityCount},
			HasZeroCaptureReg:    true,
			ZeroCaptureReg:       action.regs.uriDestDomain,
			ZeroIgnoreCategories: true,
			ScalarAdmit: ragel.PacketScalarAdmit{
				Enabled:       true,
				IntegerMask:   fieldplan.ScalarInteger,
				DigestMask:    fieldplan.ScalarDigest,
				LettersAFMask: fieldplan.ScalarLettersAF,
				UUIDMask:      fieldplan.ScalarUUID,
				DashMask:      fieldplan.ScalarDash,
				CarrierMask:   fieldplan.ScalarCarrier,
				TextWordMask:  fieldplan.TextWord,
				HasLetterTag:  fieldplan.HasLetter,
				DecimalLimit:  24,
				IdentLimit:    23,
				CarrierMinLen: 8,
				AlphaMask:     fieldplan.AlphaMask(),
				AlphaMaskLen:  24,
			},
			EnableActions: true,
		}
	}
	return ragel.CompileFlow(schema)
}
