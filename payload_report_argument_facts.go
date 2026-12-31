//go:build minirehs_regions

package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
	"github.com/yaklang/secvec/plans"
	"github.com/yaklang/secvec/vecplan"
	"sync"
)

type reportOccurrence struct {
	location   ParamLocation
	identifier bool
	key        ragel.FoldedTokenSummary
}

func independentReportKey(group []reportOccurrence, index int) bool {
	if index < 0 || index >= len(group) || len(group) > httpShortGroupLimit {
		return false
	}
	target := group[index]
	if !target.key.Valid || target.identifier {
		return false
	}
	for i, f := range group {
		if i == index || f.identifier || f.location != target.location {
			continue
		}
		if !f.key.Valid || f.key == target.key {
			return false
		}
	}
	return true
}

// Projection-only request plan. Every parser role keeps the original
// framing boundary; only named consumers acquire local subscriptions.
func compileRoleColumns(source ragel.FlowSource, columns ...ragel.FlowBinding) (*ragel.FlowPlan, error) {
	seen := map[ragel.FlowPart]bool{}
	for _, c := range columns {
		seen[c.Part] = true
	}
	for _, port := range source.Bindings {
		if !seen[port.Part] {
			seen[port.Part] = true
			columns = append(columns, ragel.FlowBinding{Part: port.Part, Role: port.Role})
		}
	}
	return ragel.CompileFlow(ragel.FlowSchema{Sources: []ragel.FlowSource{source}, Bindings: columns})
}

var reportProjectionPlan = sync.OnceValues(func() (*ragel.FlowPlan, error) {
	forms, err := vecplan.ReportForms()
	if err != nil {
		return nil, err
	}
	return compileRoleColumns(plans.PayloadSourceFor(vecplan.HeaderSurfaceWords()), ragel.FlowBinding{Part: ragel.FlowContent, Role: flowScalar, Forms: forms})
})
var recordClassColumn = sync.OnceValues(func() (*ragel.TrackClassifier, error) {
	f, err := vecplan.HistoryForms()
	if err != nil {
		return nil, err
	}
	return ragel.CompileTrackClassifier(f, ragel.TrackMaskRaw, 0)
})

var recordedProjectionPlan = sync.OnceValues(func() (*ragel.FlowPlan, error) {
	forms, err := recordClassColumn()
	if err != nil {
		return nil, err
	}
	var subErr error
	program, err := ragel.CompileMergedWithOptions(nil, ragel.ModuleFunc{ModuleName: "record_column", Build: func(b *ragel.Builder) { subErr = b.ObserveClassifier(forms) }})
	if err != nil {
		return nil, err
	}
	if subErr != nil {
		return nil, subErr
	}
	actions, err := ragel.CompileFlowActions(program, ragel.FlowActionSpec{MaxBytes: fieldplan.MaxArgumentBytes})
	if err != nil {
		return nil, err
	}
	for _, source := range plans.Sources() {
		if source.Kind == plans.FlowRequest {
			return compileRoleColumns(source, ragel.FlowBinding{Part: plans.FlowJSONString, Role: flowValue, Actions: actions, Phrase: fieldplan.OperandPhrases()})
		}
	}
	return nil, errFieldSubscription
})

type reportProjection struct {
	observed       int
	start, end     int
	argument       ragel.PhraseFacts
	facts          ragel.ViewFacts
	matched, known bool
}

func (r *reportProjection) CommitField(o ragel.FlowOutput) {
	id := o.Identity()
	if id.Part != ragel.FlowContent && id.Part != plans.FlowJSONString {
		return
	}
	r.observed++
	f := o.Facts()
	r.start, r.end, r.facts = f.RawStart, f.RawEnd, f.Raw
	bits, ok := o.Forms(ragel.RawView)
	r.known = ok && !id.Discontinuous && f.Raw.Bytes == r.end-r.start
	if id.Part == plans.FlowJSONString {
		a, ready := o.Actions()
		classifier, err := recordClassColumn()
		if !ready || err != nil || a.Status() != 0 {
			r.known = false
			return
		}
		acts := a.Results()
		bits, ok = acts.Classes(ragel.TrackRaw, classifier)
		r.known = ok && !id.Discontinuous && f.Raw.Bytes == r.end-r.start
		r.argument, ok = o.Phrase(ragel.RawView)
		r.known = r.known && ok && r.argument.Status == 0
	}
	r.matched = r.known && bits != 0 && f.Raw.Bytes <= fieldplan.MaxArgumentBytes
}

// A residual percentage can be text in a flat form argument. Every cue
// must belong to one view and a second transfer invalidates that proof.
func (m *httpFieldMeta) admitsPercentLiteral(loc ParamLocation, st *ragel.StreamStats) bool {
	if st == nil || loc != LocBody || m.container != httpForm || m.invalidEscapes != 0 || !m.residual || m.layers != 1 || m.truncated {
		return false
	}
	mask, trim, depth := &st.RawByteMask, &st.RawTrim, st.RawMaxBracketNest
	if st.HasDecoded {
		mask, trim = &st.NormByteMask, &st.NormTrim
	}
	const shape = 1<<'%' | 1<<'(' | 1<<')' | 1<<',' | 1<<'\'' | 1<<'-'
	return depth <= 1 && trim.FirstByte >= '0' && trim.FirstByte <= '9' && mask[0]&shape == shape && mask[0]&(1<<'\n'|1<<'\r') == 0
}
