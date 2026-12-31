//go:build minirehs_regions

package secvec

import (
	"errors"

	"github.com/yaklang/minirehs/ragel"
)

// HTTPFieldTrace describes an admitted field before top-K selection. The
// position in the result is the zero-based HTTPRegion.Index. Rank is one
// based, or zero for a deselected field. RankScore is the selection score.
// Occurrence counts earlier admitted fields at this location with this name,
// including those evicted from the top K. Independent name-only regions
// have their own occurrence counter. A name may itself be sensitive.
type HTTPFieldTrace struct {
	// Component is "name", "value" or "pair" for the bytes inspected.
	Component string
	Name      string
	Location  ParamLocation
	Container string
	// PositionRole refines the physical container only when explicitly
	// observed. An RPC parameter still belongs to its JSON container.
	// A filename and its attachment are independent fields.
	PositionRole            string
	Occurrence, Rank, Bytes int
	RankScore, Risk         float32
	Layers                  uint8
	Broken, Truncated       bool
	// FormPlus indicates an explicit '+' to space conversion while
	// framing the query or form. InferredPlus indicates that only the
	// decoder interpreted a literal plus as a potential space.
	FormPlus, InferredPlus bool
	// Unfolded preserves a one-to-one wire offset for every byte,
	// including whitespace introduced in place of line folding.
	Unfolded        bool
	NormalizedBytes int // Decoded length, zero when there is no decoded track.
}

func traceContainer(loc ParamLocation, kind uint8) string {
	if loc != LocBody {
		return string(loc)
	}
	switch kind {
	case httpForm:
		return "form"
	case httpJSON:
		return "json"
	case httpMultipart:
		return "multipart"
	case httpEmbeddedParts:
		return "text"
	case httpRPC:
		return "rpc"
	default:
		return "opaque"
	}
}

// DetectTraceInto runs the same detector as DetectInto, additionally recording
// field selection for offline evaluation. It never scans a payload twice.
// The returned slice reuses dst when possible. Names borrow the same storage
// as HTTPRegion.Name and are valid only until the next use of w. A caller
// reusing dst should supply the entire previous slice so names can be cleared.
// Omitted fields have no vector and are counted in Regions.Stats.OmittedFields.
func (d *HTTPDetector) DetectTraceInto(raw []byte, cfg HTTPMultiConfig, profile *HTTPProfile, w *HTTPRegionWorkspace, dst []HTTPFieldTrace) (HTTPDetection, []HTTPFieldTrace, error) {
	if w == nil {
		return HTTPDetection{}, nil, errors.New("secvec: HTTP trace requires a workspace")
	}
	w.beginTrace(dst)
	r, err := d.DetectInto(raw, cfg, profile, w)
	return r, w.endTrace(&r, err), err
}

// CaptureTraceInto is the offline equivalent of CaptureInto with the
// selection trace from the same scan. Join a sampled or retained field
// by Index before reusing the worker. Trace lifetime and handling of
// sensitive names are the same as for DetectTraceInto.
func (e *HTTPEdge) CaptureTraceInto(raw []byte, profile *HTTPProfile, w *HTTPRegionWorkspace, dst []HTTPFieldTrace) (HTTPEdgeResult, EdgeObservation, []HTTPFieldTrace, error) {
	if w == nil {
		return HTTPEdgeResult{}, EdgeObservation{}, nil, errors.New("secvec: HTTP trace requires a workspace")
	}
	w.beginTrace(dst)
	r, o, err := e.CaptureInto(raw, profile, w)
	return r, o, w.endTrace(&r.Base, err), err
}

func (w *HTTPRegionWorkspace) beginTrace(dst []HTTPFieldTrace) {
	clear(dst)
	w.trace = dst[:0]
	if dst == nil {
		w.trace = []HTTPFieldTrace{}
	}
}

// Record the same accepted occurrence used by ranking. Receipt order is
// the region index, including fields that do not survive top-K selection.
// A discontinuous envelope never promises a contiguous source interval.
func (w *HTTPRegionWorkspace) traceCommitted(i int, r *FieldResult, score, risk float32) {
	f := &r.Facts
	if w.trace != nil {
		slot, m := &w.frame.batch.slots[i], &w.views.fields[i]
		component := "value"
		if m.identifier || r.Identity.Bare {
			component = "name"
		}
		t := HTTPFieldTrace{
			Component: component, Name: slot.name, Location: slot.loc, Container: traceContainer(slot.loc, m.container),
			Bytes: f.Raw.Bytes, RankScore: score, Risk: risk, Layers: m.layers,
			PositionRole: w.positionRole(slot.loc, m),
			Broken:       m.broken || f.Status&(ragel.Invalid|ragel.Recovered) != 0,
			Truncated:    m.truncated, Unfolded: m.unfolded,
		}
		if !r.Shared && f.Derived.View != ragel.RawView {
			t.NormalizedBytes = f.Derived.Bytes
			t.FormPlus = f.Derived.View == ragel.FormView && f.Raw.ContainsByte('+')
		}
		w.trace = append(w.trace, t)
	}
	if t := w.wireTrace; t != nil {
		var span HTTPFieldSpan
		if r.Identity.Origin == ragel.PhysicalOrigin && !r.Identity.Discontinuous && f.RawStart >= 0 && f.RawEnd <= len(t.raw) && f.RawEnd > f.RawStart {
			span = HTTPFieldSpan{Start: f.RawStart, End: f.RawEnd}
		}
		if source := t.body.HTTPSourceMap; source != nil {
			offsets := HTTPFieldOffsets{Wire: span}
			if r.Signals.Listing && r.Signals.ListingChanges != 0 {
				offsets.ArgumentEncoding = ragel.FieldPercent
				offsets.ArgumentChanges = r.Signals.ListingChanges
				if r.View == ragel.FormView {
					offsets.ArgumentEncoding = ragel.FieldForm
				}
			}
			if r.Identity.Origin != ragel.PhysicalOrigin {
				offsets.Entity = HTTPFieldSpan{Start: f.RawStart, End: f.RawEnd}
			} else if x := w.session.session.cursor.Extent(); x.Open && f.RawStart >= x.Start && !x.Segmented && f.RawEnd > f.RawStart {
				offsets.Entity = HTTPFieldSpan{Start: f.RawStart - x.Start, End: f.RawEnd - x.Start}
			}
			source.Fields = append(source.Fields, offsets)
		} else {
			t.spans = append(t.spans, span)
		}
	}
}

func (w *HTTPRegionWorkspace) endTrace(r *HTTPDetection, err error) []HTTPFieldTrace {
	trace := w.trace
	w.trace = nil
	if err != nil {
		clear(trace)
		return nil
	}
	// Fast scalars and batched fields can finish out of order. Count
	// occurrences in input order, before any filtering of the trace.
	type key struct {
		nameOnly bool
		loc      ParamLocation
		name     string
	}
	seen := make(map[key]int, len(trace))
	for i := range trace {
		k := key{trace[i].Component == "name", trace[i].Location, trace[i].Name}
		trace[i].Occurrence = seen[k]
		seen[k]++
	}
	for j, field := range r.Regions.Fields {
		trace[field.Index].Rank = j + 1
	}
	return trace
}

func (w *HTTPRegionWorkspace) positionRole(loc ParamLocation, m *httpFieldMeta) string {
	if loc == LocBody && m.component == httpValueOnly && !m.identifier {
		switch {
		case m.container == httpMultipart && m.filename:
			return "filename"
		case m.container == httpMultipart && m.fileContent:
			return "file_content"
		case m.container == httpJSON && w.budget.jsonRPC && m.depth == 2 && !m.broken && !m.conflict:
			// Only params can have children in a verified envelope.
			return "rpc_field"
		}
	}
	return ""
}

type httpWireTrace struct {
	folded        map[int]HTTPFieldSpan
	raw           []byte
	spans         []HTTPFieldSpan
	directive     directiveSpan
	body          httpBodySource
	checkEnvelope bool
}

// DetectSourceTraceInto also records entity coordinates and the first
// 256 chunk ranges in the caller's mapping. No payload bytes are copied
// or retained in the map. As with DetectTraceInto, field names are borrowed.
func (d *HTTPDetector) DetectSourceTraceInto(raw []byte, cfg HTTPMultiConfig, profile *HTTPProfile, w *HTTPRegionWorkspace, dst []HTTPFieldTrace, mapping *HTTPSourceMap) (HTTPDetection, []HTTPFieldTrace, error) {
	if w == nil || mapping == nil {
		return HTTPDetection{}, nil, errors.New("secvec: HTTP source trace requires a workspace and map")
	}
	*mapping = HTTPSourceMap{Fields: mapping.Fields[:0], Chunks: mapping.Chunks[:0], BodyStart: -1, TrustedContent: cfg.ContentDecoded}
	t := httpWireTrace{raw: raw, body: httpBodySource{HTTPSourceMap: mapping}}
	w.wireTrace = &t
	defer func() { w.wireTrace = nil }()
	r, fields, err := d.DetectTraceInto(raw, cfg, profile, w, dst)
	if err != nil {
		*mapping = HTTPSourceMap{BodyStart: -1}
	}
	return r, fields, err
}

// DetectSpanTraceInto adds field offsets to DetectTraceInto in the same
// pass. Offsets are indexed by HTTPRegion.Index. Transcoded, inflated and
// synthesized values may have no exact wire interval. Never locate these
// values by searching for similar text elsewhere in the request.
func (d *HTTPDetector) DetectSpanTraceInto(raw []byte, cfg HTTPMultiConfig, profile *HTTPProfile, w *HTTPRegionWorkspace, dst []HTTPFieldTrace, spans []HTTPFieldSpan) (HTTPDetection, []HTTPFieldTrace, []HTTPFieldSpan, error) {
	if w == nil {
		return HTTPDetection{}, nil, nil, errors.New("secvec: HTTP trace requires a workspace")
	}
	t := httpWireTrace{raw: raw, spans: spans[:0]}
	w.wireTrace = &t
	defer func() { w.wireTrace = nil }()
	r, trace, err := d.DetectTraceInto(raw, cfg, profile, w, dst)
	if err != nil {
		return r, nil, nil, err
	}
	return r, trace, t.spans, nil
}

// HTTPTraceState describes active outputs and temporary scoring modes.
// No buffers, field names or request data are retained in a snapshot.
type HTTPTraceState struct {
	BusinessActive, BusinessAliases bool // relation capture and borrowed alias table
	Families, Execution             bool // temporary outputs still attached to the workspace
	Probe                           bool // a selection probe is installed
	ProbeSlots                      int  // retained projection slots
	Fields, Wire, Source            bool
	Folded, WireMessage             bool
	Detached                        bool // the temporary trace for a detached result is still attached
	OmitKeySketch, Shadowing        bool
}

// TraceState lets the owner verify that diagnostic and temporary state
// has been released before reusing this workspace.
func (w *HTTPRegionWorkspace) TraceState() HTTPTraceState {
	if w == nil {
		return HTTPTraceState{}
	}
	slots := 0
	if w.probe != nil {
		slots = len(w.probe.slots)
	}
	d := &w.resultTrace
	detached := d.folded != nil || d.raw != nil || d.spans != nil || d.directive != (directiveSpan{}) ||
		d.body.HTTPSourceMap != nil || d.body.entity != nil || d.checkEnvelope
	return HTTPTraceState{
		BusinessActive: w.business != nil && w.business.active, BusinessAliases: w.business != nil && w.business.variables.aliases != nil,
		Families: w.families != nil, Execution: w.execution != nil,
		Probe: w.probe != nil, ProbeSlots: slots,
		Fields: w.trace != nil, Wire: w.wireTrace != nil, Source: w.budget.source != nil,
		Folded: w.foldedTrace != nil, WireMessage: w.framing.WireMessage,
		Detached: detached, OmitKeySketch: w.omitKeySketch, Shadowing: w.values.shadowing,
	}
}

// PendingField reports the first occurrence with outstanding deliveries.
// This opt-in diagnostic checks metadata only, in field order.
func (w *HTTPRegionWorkspace) PendingField() (int, bool) {
	if w != nil {
		for i := range w.views.fields {
			f := &w.views.fields[i]
			if f.copies != 0 || f.extraCopies != 0 {
				return i, true
			}
		}
	}
	return -1, false
}

// GlobalProjection copies the request-wide features of the current
// detection. Capture them before reusing the owning workspace.
func (w *HTTPRegionWorkspace) GlobalProjection() HTTPGlobalVector {
	return w.global
}

// RequestVector pools the retained fields with the global features of the
// same detection. It neither reopens the input nor runs the classifier.
func (r *HTTPDetection) RequestVector(global HTTPGlobalVector) HTTPMultiVector {
	report := HTTPMultiReport{Regions: r.Regions}
	copy(report.Vector[:len(global)], global[:])
	report.pool()
	return report.Vector
}

// HTTPFieldPlanProfile reports the identity and settings of an immutable
// compiled plan. It does not expose program operations or retain input bytes.
type HTTPFieldPlanProfile struct {
	identity  *ragel.RegionPlan // equality distinguishes recompilation with the same flags
	Installed bool
	Summary   ragel.RegionPlanDiag
}

// FieldPlanProfiles reads the standard plans already installed in this
// workspace. Slot numbers identify profiles within this build only. Custom
// byte budgets may bypass these profiles.
func (w *HTTPRegionWorkspace) FieldPlanProfiles() (out [8]HTTPFieldPlanProfile) {
	return out
}

// HTTPIdentifierStats accounts for all admitted names, including those
// discarded from the bounded candidate set. Deferred describes scheduling.
type HTTPIdentifierStats struct {
	Fields, Bytes int
	Deferred      bool
}

// HTTPIdentifierProjection is a retained name's numerical prefix and
// local window. Neither the name nor the input buffer is retained.
type HTTPIdentifierProjection struct {
	Prefix [88]float32
	Window ragel.SyntaxWindow
}

// IdentifierProjectionsInto copies the current name candidates in slot
// order before workspace reuse. Call after successful detection. This
// operation neither reopens names nor changes the selection.
func (w *HTTPRegionWorkspace) IdentifierProjectionsInto(dst []HTTPIdentifierProjection) (HTTPIdentifierStats, []HTTPIdentifierProjection) {
	dst = dst[:0]
	if w == nil {
		return HTTPIdentifierStats{}, dst
	}
	r := HTTPIdentifierStats{Fields: w.totals.identifiers, Bytes: w.totals.identifierBytes, Deferred: w.delaySpectrum}
	// A request without names does not reset the reusable identifier heap.
	if r.Fields > 0 {
		for i := range w.identifiers.fields {
			q := &w.identifiers.fields[i]
			dst = append(dst, HTTPIdentifierProjection{Prefix: q.prefix, Window: q.window})
		}
	}
	return r, dst
}

// HTTPRankedValue describes a retained field at the end of selection.
// ComputedList identifies a verified report-column expression. Only such
// entries carry a vector. Low-risk selections can reuse stale storage.
type HTTPRankedValue struct {
	Rank         ragel.RegionRank
	ComputedList bool
	Vector       HTTPValueVector
}

// RankedValue reads a completed selection in rank order, before reuse.
// It neither finalizes an in-progress heap nor computes a missing vector.
func (w *HTTPRegionWorkspace) RankedValue(i int) (v HTTPRankedValue, ok bool) {
	if w == nil {
		return v, false
	}
	rank, ok := w.top.FinalRank(i)
	if !ok || uint(rank.Slot) >= uint(len(w.values.slots)) {
		return v, false
	}
	if uint(i) >= uint(len(w.out)) || w.out[i].Index != rank.Index {
		return v, false
	}
	v.Rank = rank
	if w.out[i].Vector[DimHTTPParamRisk] < minHTTPValueRisk {
		return v, true
	}
	slot := &w.values.slots[rank.Slot]
	v.ComputedList = slot.computed
	if v.ComputedList {
		v.Vector = slot.vector
	}
	return v, true
}

// HTTPParamRisk returns the maximum attack primitive for one field's
// payload projection. It is a selection feature, not a calibrated score.
func (v *PVec2x) HTTPParamRisk() float32 {
	if v == nil {
		return 0
	}
	return maxParamSlotAttack(v)
}

// ObserveField adds a field projection to the unnormalized request
// accumulator. Supply every admitted field in its original order.
func (g *HTTPGlobalVector) ObserveField(v *PVec2x, loc ParamLocation, evidence float32, window ragel.SyntaxWindow) {
	if g != nil && v != nil {
		g.observe(v, loc, v.HTTPParamRisk(), evidence, window)
	}
}

// HTTPMappingAvailable reports whether a field's edit map is usable by
// the bounded HTTP structure projection. A larger diagnostic map can have
// full byte coverage and still exceed this budget.
func HTTPMappingAvailable(m *ragel.FieldSyntax, enc ragel.FieldEncoding) bool {
	return nativeFieldMapped(m, enc)
}

// HTTPModelInputs is a detached schema of the features read by a forest.
// Used is strictly increasing and contains no leaves or duplicate splits.
type HTTPModelInputs struct {
	Width int
	Used  []int
}

func forestInputs(f *httpForest) (out HTTPModelInputs) {
	if f == nil || f.width <= 0 {
		return out
	}
	out.Width = f.width
	seen := make([]bool, out.Width)
	for _, tree := range f.trees {
		for _, node := range tree {
			if node.feature != httpParamLeaf && int(node.feature) < len(seen) {
				seen[node.feature] = true
			}
		}
	}
	for i, used := range seen {
		if used {
			out.Used = append(out.Used, i)
		}
	}
	return out
}

// Inputs describes the request model's input columns.
func (m *HTTPMultiModel) Inputs() HTTPModelInputs { return forestInputs((*httpForest)(m)) }

// Inputs describes the retained-value model's input columns.
func (m *HTTPValueModel) Inputs() HTTPModelInputs { return forestInputs((*httpForest)(m)) }

// Inputs describes the preselection model's input columns.
func (m *HTTPRegionRanker) Inputs() HTTPModelInputs {
	if m == nil {
		return HTTPModelInputs{}
	}
	return forestInputs(&m.httpForest)
}
