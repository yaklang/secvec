//go:build minirehs_regions && secvec_training

package secvec

import (
	"errors"

	"github.com/yaklang/minirehs/ragel"
)

// HTTPFeatureObservation is an ephemeral numeric training view. Field
// indexes the original admitted region, or -1 for the whole request.
// No input string, name, host, or decision is used as a feature.
type HTTPFeatureObservation struct {
	Stage               string
	Field, Bytes        int
	Location, Container uint8
	Flags               uint32
	Vector              []float32
}

// Field flags describe the actual lane. Decision and permission flags
// apply only to the request and review stages.
const (
	AuditFast uint32 = 1 << iota
	AuditDecoded
	AuditNonValue
	AuditIdentifier
	AuditBroken
	AuditHard
	AuditOuterJSON
	AuditTruncated
	AuditMayPass
	AuditMayAlert
	AuditIncomplete
	AuditReview
	AuditAlert
	AuditProtected
	AuditPending

	// AuditSparse marks a fast field with only its committed shape and,
	// for values, length and entropy summaries. The other columns are
	// unavailable. No content or position rows accompany such a field.
	AuditSparse
)

type httpFeatureAudit struct {
	emit       func(HTTPFeatureObservation) error
	err        error
	sizes      []int
	normalized bool
	positions  bool
}

func (a *httpFeatureAudit) contentMin() int {
	if a.emit != nil {
		return 1
	}
	return 0
}

// WalkHTTPFeatures runs the production screening and review stages once.
// The callback borrows the vector until it returns. A value observation
// covers a retained primitive with a live value vector. A review observation
// is an eligible candidate, including those protected from an automatic
// pass. Neither implies that every tree was evaluated. Request labels must
// never be assigned to the fields in a multi-field request.
func (d *HTTPDetector) WalkHTTPFeatures(raw []byte, cfg HTTPMultiConfig, w *HTTPRegionWorkspace, emit func(HTTPFeatureObservation) error) (HTTPDetection, error) {
	return d.walkHTTPFeatures(raw, cfg, w, emit, false, false)
}

// WalkHTTPFeatureViews adds sparse normalized observations to WalkHTTPFeatures.
// Join on field ordinal. Bytes is the decoded length on this stage only.
func (d *HTTPDetector) WalkHTTPFeatureViews(raw []byte, cfg HTTPMultiConfig, w *HTTPRegionWorkspace, emit func(HTTPFeatureObservation) error) (HTTPDetection, error) {
	return d.walkHTTPFeatures(raw, cfg, w, emit, true, false)
}

// WalkHTTPRelations adds sparse position rows to WalkHTTPFeatureViews.
// Fast paths and incomplete or unsupported observations have no row.
func (d *HTTPDetector) WalkHTTPRelations(raw []byte, cfg HTTPMultiConfig, w *HTTPRegionWorkspace, emit func(HTTPFeatureObservation) error) (HTTPDetection, error) {
	return d.walkHTTPFeatures(raw, cfg, w, emit, true, true)
}

func (d *HTTPDetector) walkHTTPFeatures(raw []byte, cfg HTTPMultiConfig, w *HTTPRegionWorkspace, emit func(HTTPFeatureObservation) error, normalized, positions bool) (HTTPDetection, error) {
	if d == nil || d.filter == nil || w == nil || w.headers != nil || emit == nil || w.audit.emit != nil {
		return HTTPDetection{}, errors.New("secvec: initialized detector, uncached workspace and audit callback required")
	}
	w.audit.emit = emit
	w.audit.normalized = normalized
	w.audit.positions = positions
	defer func() { w.audit = httpFeatureAudit{} }()
	r, candidates, err := d.filter.ReviewCandidatesInto(raw, cfg, nil, w)
	if err != nil || w.audit.err != nil {
		return HTTPDetection{}, errors.Join(err, w.audit.err)
	}
	out := HTTPDetection{HTTPFilterResult: r}
	if r.Review {
		d.resolve(&out, candidates, w, false)
	}
	var flags uint32
	if out.Alert {
		flags |= AuditAlert
	}
	if out.Review {
		flags |= AuditReview
	}
	if out.Incomplete {
		flags |= AuditIncomplete
	}
	if out.Outcome == HTTPReviewProtected {
		flags |= AuditProtected
	}
	if out.Outcome == HTTPReviewPending {
		flags |= AuditPending
	}
	multi := w.TrainingMultiVector(r.Regions)
	if err := emit(HTTPFeatureObservation{Stage: "multi", Field: -1, Bytes: len(raw), Flags: flags, Vector: multi[:]}); err != nil {
		return out, err
	}
	record := func(stage string, f *HTTPRegion, v []float32, extra uint32) error {
		if f.Identifier {
			extra |= AuditIdentifier
		}
		return emit(HTTPFeatureObservation{
			Stage: stage, Field: f.Index, Bytes: w.audit.sizes[f.Index], Location: uint8(locationIndex(f.Location) + 1),
			Container: w.views.fields[f.Index].container, Flags: flags | extra, Vector: v,
		})
	}
	ranks := w.top.Finish()
	for j := range r.Regions.Fields {
		f := &r.Regions.Fields[j]
		if err := record("selected", f, f.Vector[:DimHTTPParamSketchStart], 0); err != nil {
			return out, err
		}
		if !f.Identifier && f.Vector[DimHTTPParamRisk] >= minHTTPValueRisk {
			if err := record("value", f, w.values.slots[ranks[j].Slot].vector[:], 0); err != nil {
				return out, err
			}
		}
	}
	for i := range candidates {
		c := &candidates[i]
		var perm uint32
		if c.MayPass {
			perm |= AuditMayPass
		}
		if c.MayAlert {
			perm |= AuditMayAlert
		}
		if err := record("review", &r.Regions.Fields[c.Field], c.Vector[:], perm); err != nil {
			return out, err
		}
	}
	return out, nil
}

// WalkPayloadFeatures uses the same segment boundaries and normalization
// as DetectPayload. A segment is not assumed to share its document's label.
func WalkPayloadFeatures(raw []byte, emit func(HTTPFeatureObservation) error) error {
	return walkPayloadFeatures(raw, emit, false, false)
}

// WalkPayloadFeatureViews adds one normalized row per complete, nonempty
// decoded segment. Field is the same ordinal as the raw content row.
func WalkPayloadFeatureViews(raw []byte, emit func(HTTPFeatureObservation) error) error {
	return walkPayloadFeatures(raw, emit, true, false)
}

// WalkPayloadRelations adds position rows to WalkPayloadFeatureViews.
// Each observation uses its own segment's coordinate system.
func WalkPayloadRelations(raw []byte, emit func(HTTPFeatureObservation) error) error {
	return walkPayloadFeatures(raw, emit, true, true)
}

func walkPayloadFeatures(raw []byte, emit func(HTTPFeatureObservation) error, normalized, _ bool) error {
	if emit == nil {
		return errors.New("secvec: missing audit output")
	}
	var session FieldSession
	var vec PVec2x
	var st ragel.StreamStats
	var obs ContentObservation
	var gotVec, gotObs bool
	if err := session.ResetPayloadFacts(0, func(r FieldResult) {
		if v, ok := r.Vector(); ok {
			vec, gotVec = v, true
		}
	}); err != nil {
		return err
	}
	if err := session.ObserveActions(func(fa FieldActionFacts) {
		st = fa.Actions.Statistics()
		gotObs = obs.Capture(fa.Actions, summaryDecodeBytes)
	}); err != nil {
		return err
	}
	if _, err := session.Feed(raw, true); err != nil {
		return err
	}
	if !gotVec || !gotObs {
		return ErrProjectionUnavailable
	}
	var sum segmentSummary
	x := contextInputs(&vec, &st, &sum)
	if err := emit(HTTPFeatureObservation{Stage: "payload", Field: 0, Bytes: len(raw), Vector: x[:]}); err != nil {
		return err
	}
	views := obs.Views()
	if err := emit(HTTPFeatureObservation{Stage: "content", Field: 0, Bytes: len(raw), Vector: views.Raw.Vector[:]}); err != nil {
		return err
	}
	if normalized && views.NormalizedBytes > 0 {
		if err := emit(HTTPFeatureObservation{Stage: "normalized", Field: 0, Bytes: views.NormalizedBytes, Vector: views.Normalized[:]}); err != nil {
			return err
		}
	}
	return nil
}

// TrainingWindow returns the independent window coordinates substituted
// for columns 48..55 during pooling. It does not read the field name.
func (r *HTTPRegion) TrainingWindow() [8]float32 {
	return windowFeatures(r.Window)
}

// TrainingMultiVector reconstructs the exact global and pooled local inputs
// from the most recent successful DetectInto on w. Supply its borrowed
// Regions before reuse. No fields are scanned or classified again.
func (w *HTTPRegionWorkspace) TrainingMultiVector(regions HTTPRegionReport) HTTPMultiVector {
	multi := HTTPMultiReport{Regions: regions}
	copy(multi.Vector[:128], w.global[:])
	multi.pool()
	return multi.Vector
}

// FeatureAuditActive reports whether the training build still owns a
// feature observer. Call on the owning worker after an observation ends,
// including when a callback aborted it.
func (w *HTTPRegionWorkspace) FeatureAuditActive() bool {
	return w != nil && w.audit.emit != nil
}
