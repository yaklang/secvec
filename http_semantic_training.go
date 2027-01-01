//go:build minirehs_regions && secvec_training

package secvec

import "errors"

// HTTPSemanticObservation is a borrowed, scoreable value in one request.
// Index is zero-based in the parsed request. Rank is one-based among all
// retained fields, including unscored ones. Wire can be empty for a derived
// value. Do not infer a missing span from repeated text in a request.
type HTTPSemanticObservation struct {
	Index, Rank int
	Location    ParamLocation
	Container   string
	Wire        HTTPFieldSpan
	Vector      []float32
}

// ObserveSemanticInto exposes the same field features as DetectSemanticResultInto
// without loading a request forest. Use a teacher that excludes the entire
// parent group and any held-out folds. The visitor must not modify or retain
// the vector or reenter this workspace. These features are sensitive.
// Unscored fields stay in the counts. Best and Bound have no scores.
func (d *HTTPDetector) ObserveSemanticInto(raw []byte, cfg HTTPMultiConfig, profile *HTTPProfile, w *HTTPSemanticWorkspace, input HTTPInputState, teacher *PayloadSemanticRankModel, visit func(HTTPSemanticObservation) error) (DetectionResult, HTTPSemanticRanking, error) {
	if w != nil {
		w.selected = false
	}
	if w == nil || teacher == nil || teacher.joint == nil || visit == nil {
		r := DetectionResult{Review: true}
		r.Coverage.InputBytes = len(raw)
		r.summarize()
		return r, HTTPSemanticRanking{}, errors.New("secvec: HTTP semantic export requires a workspace, teacher and visitor")
	}
	r, err := w.observe(d, raw, cfg, profile, input, teacher, httpProjectionFull)
	if err != nil {
		return r, HTTPSemanticRanking{}, err
	}
	x := &w.work
	q, peers := projectHTTPValues(x, teacher, nil)
	ranks := x.top.Finish()
	w.selected = true
	for j, rank := range ranks {
		if rank.Slot < 0 || rank.Slot >= len(x.semantic.slots) || x.semantic.slots[rank.Slot] == nil {
			continue
		}
		slot := x.semantic.slots[rank.Slot]
		if !slot.available {
			continue
		}
		v := &x.out[j]
		peers.finish(&slot.vector, q.Scored, len(x.out))
		if err := visit(HTTPSemanticObservation{
			Index: v.Index, Rank: j + 1, Location: v.Location,
			Container: traceContainer(v.Location, modelFraming(x.views.fields[v.Index].container)),
			Wire:      x.resultSpans[v.Index],
			Vector:    slot.vector[:HTTPSemanticWidth:HTTPSemanticWidth],
		}); err != nil {
			return r, q, err
		}
	}
	return r, q, w.state.values.visit(x, raw)
}
