//go:build minirehs_regions

package secvec

import (
	"errors"
	"unsafe"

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

func (w *HTTPRegionWorkspace) initTrace(n int) {
	if w.wireTrace != nil {
		t := w.wireTrace
		t.folded = nil
		if s := t.body.HTTPSourceMap; s != nil {
			if cap(s.Fields) < n {
				s.Fields = make([]HTTPFieldOffsets, n)
			} else {
				s.Fields = s.Fields[:n]
				clear(s.Fields)
			}
		} else if cap(t.spans) < n {
			t.spans = make([]HTTPFieldSpan, n)
		} else {
			t.spans = t.spans[:n]
			clear(t.spans)
		}
	}
	if w.trace != nil {
		if cap(w.trace) < n {
			w.trace = make([]HTTPFieldTrace, n)
		} else {
			w.trace = w.trace[:n]
		}
	}
	// Resolve source identities once while the batch still owns the field.
	// A shared or cached prefix may be committed without any backing bytes.
	for i, data := range w.frame.batch.rawSlices[:n] {
		if w.trace != nil {
			w.trace[i] = HTTPFieldTrace{Bytes: len(data)}
		}
		if t := w.wireTrace; t != nil {
			f, m := &w.frame.batch.slots[i], &w.views.fields[i]
			wire := locateField(t.raw, data, f, m)
			if f.loc == LocBody && wire.End <= wire.Start && w.budget.fold.entity != nil {
				fold := &w.budget.fold
				field := locateField(fold.entity, data, f, m)
				if field.End > field.Start {
					if t.folded == nil {
						t.folded = make(map[int]HTTPFieldSpan)
					}
					t.folded[i] = field
					if w.trace != nil {
						if w.foldedTrace == nil {
							w.foldedTrace = make(map[int]HTTPFieldSpan)
						}
						w.foldedTrace[i] = fold.wireWindow(field.Start, field.End, len(t.raw))
					}
				}
			}
			if sm := t.body.HTTPSourceMap; sm != nil {
				sm.Fields[i].Wire = wire
				if f.loc == LocBody {
					sm.Fields[i].Entity = locateField(t.body.entity, data, f, m)
				}
			} else {
				t.spans[i] = wire
			}
		}
	}
}

// wireWindow maps a half-open interval through the exact offset table
// captured on a contiguous wire body. A transformed buffer alone does
// not establish an association with any occurrence in the request.
func (f *httpFoldTrace) wireWindow(start, end, limit int) HTTPFieldSpan {
	if start < 0 || end <= start || end >= len(f.offsets) || f.base <= 0 {
		return HTTPFieldSpan{}
	}
	left, right := f.base+int(f.offsets[start]), f.base+int(f.offsets[end])
	if left < f.base || right <= left || right > limit {
		return HTTPFieldSpan{}
	}
	return HTTPFieldSpan{left, right}
}

func (w *HTTPRegionWorkspace) traceField(i int, score, risk float32) {
	b := &w.frame.batch
	f, m := &b.slots[i], &w.views.fields[i]
	if t := w.wireTrace; t != nil && t.folded != nil {
		a := &m.island
		if field, ok := t.folded[i]; ok && a.label != 0 && !a.wire && int(a.end) <= field.End-field.Start {
			span := w.budget.fold.wireWindow(field.Start+int(a.start), field.Start+int(a.end), len(t.raw))
			if span.End > span.Start && uint64(span.End) <= uint64(^uint32(0)) {
				a.start, a.end, a.decoded, a.wire = uint32(span.Start), uint32(span.End), true, true
			}
		}
	}
	if w.trace == nil {
		return
	}
	w.trace[i] = HTTPFieldTrace{
		Component: [...]string{"value", "name", "pair"}[m.component],
		Name:      f.name, Location: f.loc, Container: traceContainer(f.loc, m.container),
		Bytes: w.trace[i].Bytes, RankScore: score, Risk: risk, Layers: m.layers,
		Broken: m.broken, Truncated: m.truncated,
		FormPlus: m.formPlus, Unfolded: m.unfolded,
		PositionRole: w.positionRole(f.loc, m),
	}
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

func locateField(source, scanned []byte, f *httpParamRef, m *httpFieldMeta) HTTPFieldSpan {
	if len(scanned) == 0 || len(scanned) > len(source) {
		return HTTPFieldSpan{}
	}
	ptr := unsafe.SliceData(scanned)
	if m.formPlus || m.unfolded {
		// A plus substitution or unfolding changes only the address.
		// The original value (or the key of a joint span) is borrowed.
		ptr = unsafe.StringData(f.value)
		if m.component == httpPair {
			ptr = unsafe.StringData(f.name)
		}
	}
	// Only use the integer difference as a candidate index. Check actual
	// pointer identity even when equal-sized copies or duplicates exist.
	i := uintptr(unsafe.Pointer(ptr)) - uintptr(unsafe.Pointer(unsafe.SliceData(source)))
	if i > uintptr(len(source)-len(scanned)) || &source[i] != ptr {
		return HTTPFieldSpan{}
	}
	return HTTPFieldSpan{int(i), int(i) + len(scanned)}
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
	if w != nil {
		for i, plan := range w.fieldPlans {
			if plan != nil {
				out[i] = HTTPFieldPlanProfile{identity: plan, Installed: true, Summary: plan.DiagSummary()}
			}
		}
	}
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
