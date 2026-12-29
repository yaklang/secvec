//go:build minirehs_regions && secvec_training

package secvec

import (
	"errors"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/vecplan"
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

func auditNormalized(row HTTPFeatureObservation, e *payloadRulesEngine, w *embedWorkspace, limit int, emit func(HTTPFeatureObservation) error) error {
	st := &w.sc.Stats
	if !st.HasDecoded || st.NormLen == 0 || st.BytesTotal > limit {
		return nil
	}
	v := projectNormalized(e, w.sc)
	row.Stage, row.Bytes, row.Vector = "normalized", st.NormLen, v[:]
	row.Flags |= AuditDecoded
	return emit(row)
}

func (a *httpFeatureAudit) beginField(w *HTTPRegionWorkspace, i, width int) HTTPFeatureObservation {
	f := &w.views.fields[i]
	if a.sizes == nil {
		a.sizes = make([]int, len(w.frame.batch.slots))
	}
	a.sizes[i] = width
	var flags uint32
	if f.component != httpValueOnly {
		flags |= AuditNonValue
	}
	if f.identifier {
		flags |= AuditIdentifier
	}
	if f.broken || f.conflict {
		flags |= AuditBroken
	}
	if f.truncated {
		flags |= AuditTruncated
	}
	return HTTPFeatureObservation{
		Stage: "field", Field: i, Bytes: width,
		Location: uint8(locationIndex(w.frame.batch.slots[i].loc) + 1), Container: f.container, Flags: flags,
	}
}

// Consume the same numbers as the sparse accumulator. An observer must
// not promote a pruned field to a ranked vector or restart the scanner.
func (a *httpFeatureAudit) sparseField(w *HTTPRegionWorkspace, i, width int, shape uint8, fit, lenLog, ent float32) {
	if a.emit == nil || a.err != nil {
		return
	}
	row := a.beginField(w, i, width)
	row.Flags |= AuditFast | AuditSparse
	var x [payloadContextDim]float32
	if shape > 0 && shape <= 6 {
		x[shape-1] = fit
	}
	x[DimPayloadLenLog], x[DimShannonEntropy] = lenLog, ent
	row.Vector = x[:]
	a.err = a.emit(row)
}

func (a *httpFeatureAudit) fieldOutput(w *HTTPRegionWorkspace, i int, out ragel.RegionOutput, v *PVec2x, st *ragel.StreamStats, m *segmentSummary) {
	if a.emit == nil || a.err != nil {
		return
	}
	f := &w.views.fields[i]
	width := out.Width()
	if width == 0 {
		width = f.valueWidth
	}
	row := a.beginField(w, i, width)
	var x [payloadContextDim]float32
	if m == nil || st == nil {
		row.Flags |= AuditFast
		copy(x[:88], v[:88])
	} else {
		if st.HasDecoded {
			row.Flags |= AuditDecoded
		}
		if m.hardExploit {
			row.Flags |= AuditHard
		}
		if m.outerJSON {
			row.Flags |= AuditOuterJSON
		}
		x = contextInputs(v, st, m)
	}
	row.Vector = x[:]
	a.err = a.emit(row)
	if a.err == nil && m != nil && st != nil {
		if a.positions && !f.truncated && !f.overflow && !f.broken && !f.conflict {
			facts := out.Facts()
			a.err = emitChainLayout(row, st, w.decodeLimit(), func(tr ragel.TrackKind) (ragel.ChainLayout, bool) {
				return vecplan.ChainLayout().FromRegion(facts, tr)
			}, a.emit)
			if a.err != nil {
				return
			}
		}

		var rawFreq, decFreq [256]uint32
		if out.Facts().ContentHistogram(ragel.TrackRaw, &rawFreq) {
			var decPtr *[256]uint32
			if st.HasDecoded && out.Facts().ContentHistogram(ragel.TrackDecoded, &decFreq) {
				decPtr = &decFreq
			}
			var cPtr *ragel.ContentStats
			if c, ok := out.Facts().ContentStats(); ok {
				cPtr = &c
			}
			vec := projectContentWithFacts(w.engine, st, cPtr, &rawFreq, decPtr, out.Actions(), w.decodeLimit())
			row.Stage, row.Vector = "content", vec[:]
			a.err = a.emit(row)
			if a.normalized && a.err == nil && !f.truncated && !f.overflow && !f.broken && !f.conflict &&
				st.HasDecoded && st.NormLen > 0 && st.BytesTotal <= w.decodeLimit() {
				nv := projectNormalizedWithFacts(w.engine, st, out.Actions())
				row.Stage, row.Bytes, row.Vector = "normalized", st.NormLen, nv[:]
				row.Flags |= AuditDecoded
				a.err = a.emit(row)
			}
		}
	}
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

func walkPayloadFeatures(raw []byte, emit func(HTTPFeatureObservation) error, normalized, positions bool) error {
	if emit == nil {
		return errors.New("secvec: missing audit output")
	}
	s := newPayloadStream(raw)
	s.contentMinBytes = 1
	defer s.close()
	for i := 0; s.next(); i++ {
		x := contextInputs(&s.vector, &s.ws.sc.Stats, &s.sum)
		if err := emit(HTTPFeatureObservation{Stage: "payload", Field: i, Bytes: len(s.bytes), Vector: x[:]}); err != nil {
			return err
		}
		if positions {
			if err := emitChainLayout(HTTPFeatureObservation{Field: i, Bytes: len(s.bytes)}, &s.ws.sc.Stats, summaryDecodeBytes, func(tr ragel.TrackKind) (ragel.ChainLayout, bool) {
				return vecplan.ChainLayout().FromScratch(s.ws.sc, s.bytes, tr)
			}, emit); err != nil {
				return err
			}
		}
		v := projectContent(s.engine, s.ws.sc, summaryDecodeBytes)
		if err := emit(HTTPFeatureObservation{Stage: "content", Field: i, Bytes: len(s.bytes), Vector: v[:]}); err != nil {
			return err
		}
		if normalized {
			if err := auditNormalized(HTTPFeatureObservation{Field: i}, s.engine, s.ws, summaryDecodeBytes, emit); err != nil {
				return err
			}
		}
	}
	return s.err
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
