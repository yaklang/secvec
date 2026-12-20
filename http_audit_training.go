//go:build minirehs_regions && secvec_training

package secvec

import "errors"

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

// The field flags refer to the actual lane. The last flags describe the
// decision and permissions at the request and review stages only.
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

func (a *httpFeatureAudit) field(w *HTTPRegionWorkspace, i int, v *PVec2x, m *segmentSummary) {
	if a.emit == nil || a.err != nil {
		return
	}
	f := &w.views.fields[i]
	if a.sizes == nil {
		a.sizes = make([]int, len(w.frame.batch.slots))
	}
	a.sizes[i] = len(w.frame.batch.rawSlices[i])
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
	var x [payloadContextDim]float32
	if m == nil {
		flags |= AuditFast
		copy(x[:88], v[:88])
	} else {
		st := &w.embed.sc.Stats
		if st.HasDecoded {
			flags |= AuditDecoded
		}
		if m.hardExploit {
			flags |= AuditHard
		}
		if m.outerJSON {
			flags |= AuditOuterJSON
		}
		x = contextInputs(v, st, m)
	}
	row := HTTPFeatureObservation{
		Stage: "field", Field: i, Bytes: len(w.frame.batch.rawSlices[i]),
		Location: uint8(locationIndex(w.frame.batch.slots[i].loc) + 1), Container: f.container, Flags: flags, Vector: x[:],
	}
	a.err = a.emit(row)
	if a.positions && a.err == nil && m != nil && flags&(AuditTruncated|AuditBroken) == 0 && !f.overflow {
		a.err = emitChainLayout(row, w.embed.sc, w.frame.batch.rawSlices[i], w.decodeLimit(), a.emit)
	}
	if a.err == nil && m != nil {
		vec := projectContent(w.engine, w.embed.sc, w.decodeLimit())
		row.Stage, row.Vector = "content", vec[:]
		a.err = a.emit(row)
		if a.normalized && a.err == nil && !f.truncated && !f.overflow && !f.broken && !f.conflict {
			a.err = auditNormalized(row, w.engine, &w.embed, w.decodeLimit(), a.emit)
		}
	}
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
			if err := emitChainLayout(HTTPFeatureObservation{Field: i, Bytes: len(s.bytes)}, s.ws.sc, s.bytes, summaryDecodeBytes, emit); err != nil {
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
