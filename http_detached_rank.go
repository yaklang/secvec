//go:build minirehs_regions

package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
	"github.com/yaklang/secvec/vecplan"
)

type ProjectionStats struct{ Fields, Bytes, Recovered int }

// ProjectionStats counts committed text tickets at their delivery point. It is
// intentionally separate from logical observations and verdicts.
func (w *HTTPRegionWorkspace) ProjectionStats() ProjectionStats { return w.projectionStats }

// observeTextField accounts for the original grammar subscription even
// when the action program chooses a shorter or an independent spelling.
// A terminal ticket and a full delivery are mutually exclusive. A ticket
// describes a ready input, not permission to omit an action or a model.
func (w *HTTPRegionWorkspace) observeTextField(r *FieldResult, f *ragel.FieldFacts, complete bool, origin ragel.FieldOrigin) {
	st := &w.frame.batch.stats
	var count *vecplan.TextStats
	id := r.Identity
	switch id.Part {
	case plans.FlowQueryName, plans.FlowQueryValue, plans.FlowFormName, plans.FlowFormValue:
		count = &st.ParameterText
	case plans.FlowCookieName, plans.FlowCookieValue:
		count = &st.CookieText
	}
	if count != nil {
		count.Charge(r.TextWork)
		count.Add(f)
	}
	if id.Discontinuous || f.Raw.Bytes == 0 {
		return
	}
	value := id.Part == plans.FlowQueryValue || id.Part == plans.FlowFormValue || id.Part == plans.FlowCookieValue
	if value && complete && f.Raw.HasTerminal && f.Raw.Terminal.Forms&vecplan.RankedTextForms != 0 && f.RawEnd-f.RawStart == f.Raw.Bytes {
		w.projectionStats.Fields++
		w.projectionStats.Bytes += f.Raw.Bytes
		if f.Status != 0 {
			w.projectionStats.Recovered++
		}
		return
	}
	if w.dispatch == nil || (!complete && r.State != FieldPartial) {
		return
	}
	// Profiles of a second scanner are intentionally absent. Form/List are
	// the already committed field facts, including their source role.
	x := HTTPDispatch{Origin: origin}
	if count != nil {
		part := HTTPDispatchField{Role: r.Role, RawStart: f.RawStart, RawEnd: f.RawEnd,
			Raw:     HTTPDispatchView{Bytes: f.Raw.Bytes, Mask: f.Raw.Mask, Transform: f.Raw.Transform},
			Derived: HTTPDispatchView{Bytes: f.Derived.Bytes, Mask: f.Derived.Mask, Transform: f.Derived.Transform}}
		if count == &st.CookieText {
			x.List = part
		} else {
			x.Form = part
		}
	}
	w.dispatch(x)
}
