package secvec

import (
	"slices"

	"github.com/yaklang/secvec/vecplan"
)

type httpKeySignals vecplan.AssignmentSignals

// Candidates over the primary budget own their evidence until promoted.
// Never copy a discarded candidate's measurements to the exchange.
func (b *httpParamBatch) commitHints(out vecplan.AssignmentSignals, deferred bool) {
	if b.regions != nil || out == 0 {
		return
	}
	if deferred {
		b.overflow[len(b.overflow)-1].hints = httpKeySignals(out)
	} else {
		b.signals |= httpKeySignals(out)
	}
}

func (s httpKeySignals) project(hb *[40]float32) {
	if vecplan.AssignmentSignals(s)&vecplan.RequestCredential != 0 {
		hb[Dim2xHTTPIsAuthLogin-88] = max(hb[Dim2xHTTPIsAuthLogin-88], .92)
	}
	if vecplan.AssignmentSignals(s)&vecplan.RequestProcedure != 0 {
		hb[Dim2xHTTPIsWebhookRPC-88] = 1
	}
	if vecplan.AssignmentSignals(s)&vecplan.RequestBulk != 0 {
		hb[Dim2xHTTPIsBulkExport-88] = max(hb[Dim2xHTTPIsBulkExport-88], .88)
	}
}

type httpFlowEvidence struct {
	request                       httpRequestEvidence
	response                      httpResponseEvidence
	pool                          httpFlowMoments
	sketch                        httpTokenSketch
	hints                         httpKeySignals
	meta                          FlowMeta
	requestBytes                  int
	hasResponse, missing, present bool
}

// The field classifier sees only the initial protocol evidence. Key signals,
// request-wide pooling and response coupling are applied afterwards.
func (e *httpFlowEvidence) complete(hb *[40]float32, dst *PVec2x) {
	e.hints.project(hb)
	base := (*[88]float32)(dst[:88])
	e.pool.project(hb, base)
	if e.hasResponse {
		hb[Dim2xHasHTTPCtx-88] = 1
		e.response.project(hb, base, &e.request, e.requestBytes, e.meta)
	}
	e.sketch.finish(hb[Dim2xHTTPSketchStart-88 : Dim2xHTTPSketchStart-88+Dim2xHTTPSketchCount])
	copy(dst[88:], hb[:])
	dst[Dim2xParamLocCode] = 0
	if e.missing {
		markUnavailable(dst[:])
	}
}

// Per-slot measurements cannot inherit another field's response evidence
// when their own signal falls below the original activation boundary.
func stampHTTPContext(v *PVec2x, loc float32, hb *[40]float32) {
	copy(v[88:], hb[:])
	v[Dim2xParamLocCode] = loc
	own := maxParamSlotAttack(v)
	if own < .15 && v[DimQuoteImbalance] < .4 && v[DimWeirdWhitespace] < .5 {
		v[Dim2xHTTPMaxParamAtk] = own
		v[Dim2xHTTPCoupling] = 0
		v[Dim2xHTTPEchoCmd] = 0
		v[Dim2xHTTPLeakStackSQL] = 0
		v[Dim2xHTTPLeakSecret] = 0
	}
}

// HTTPFlowFacts contains detached protocol measurements and a borrowed,
// ordered slice of field observations. It retains no raw or decoded text.
// A zero value denotes an absent subscription.
type HTTPFlowFacts struct {
	exchange httpFlowEvidence
	fields   []HTTPParamFacts
}

// DissectHTTPWithFacts observes the public independent-value view. The
// transaction aggregate always uses the model's chosen spellings.
func DissectHTTPWithFacts(req, resp []byte, w *FlowWorkspace) (*FlowDissection, []HTTPParamVector, HTTPFlowFacts) {
	return dissectFlowFacts(req, resp, w, valueParameter)
}

// DissectHTTPModelWithFacts observes the same fields as DissectHTTPModelParamsInto.
// The returned slices are workspace-owned. Call Capture to retain observations.
func DissectHTTPModelWithFacts(req, resp []byte, w *FlowWorkspace) (*FlowDissection, []HTTPParamVector, HTTPFlowFacts) {
	return dissectFlowFacts(req, resp, w, modelParameter)
}

func dissectFlowFacts(req, resp []byte, w *FlowWorkspace, source parameterSource) (*FlowDissection, []HTTPParamVector, HTTPFlowFacts) {
	if w == nil {
		w = new(FlowWorkspace)
	}
	w.views.transaction = &w.exchange
	defer func() { w.views.transaction = nil }()
	d, p, fields := observeParameters(req, resp, w, source)
	return d, p, HTTPFlowFacts{exchange: w.exchange, fields: fields}
}

// Capture copies only field facts, without retaining the flow workspace.
func (f HTTPFlowFacts) Capture() HTTPFlowFacts {
	f.fields = slices.Clone(f.fields)
	return f
}

func (f *HTTPFlowFacts) FieldCount() int { return len(f.fields) }

func (f *HTTPFlowFacts) Parameter(i int) (HTTPParamFacts, bool) {
	if f == nil || uint(i) >= uint(len(f.fields)) {
		return HTTPParamFacts{}, false
	}
	return f.fields[i], true
}

// ProjectInto reconstructs the transaction. ToPVec returns the exact
// 64-dimensional pooled payload prefix. Failure leaves dst unchanged.
func (f *HTTPFlowFacts) ProjectInto(dst *PVec2x) bool {
	return f.project(dst, nil, false)
}

// ProjectAllInto also reconstructs each contextualized slot, in wire order.
// The destination slice must have exactly FieldCount entries.
func (f *HTTPFlowFacts) ProjectAllInto(dst *PVec2x, slots []PVec2x) bool {
	return f.project(dst, slots, true)
}

func (f *HTTPFlowFacts) project(dst *PVec2x, slots []PVec2x, all bool) bool {
	if f == nil || dst == nil || !f.exchange.present || f.exchange.missing {
		return false
	}
	e := &f.exchange
	if all {
		if len(slots) != e.pool.count || len(f.fields) != len(slots) {
			return false
		}
		for i := range f.fields {
			x := &f.fields[i]
			if !x.context.present || x.context.index != i || uint(x.context.loc) >= 5 || unavailablePayload(x.prefix[:]) {
				return false
			}
		}
	}
	var hb [40]float32
	if e.requestBytes > 0 {
		e.request.project(&hb)
	}
	e.complete(&hb, dst)
	if all {
		for i := range f.fields {
			x := &f.fields[i]
			copy(slots[i][:88], x.prefix[:])
			stampHTTPContext(&slots[i], float32(x.context.loc+1)/5, &hb)
		}
	}
	return true
}
