//go:build minirehs_regions

package secvec

import (
	"errors"
	"unsafe"
)

// HTTPFieldTrace describes an admitted field before top-K selection. The
// position in the result is the zero-based HTTPRegion.Index. Rank is one
// based, or zero for a deselected field. RankScore is the selection score.
// Occurrence counts earlier admitted fields at this location with this name,
// including those evicted from the top K. Independent name-only regions
// have their own occurrence counter. A name may itself be sensitive.
type HTTPFieldTrace struct {
	// Component is "name", "value" or "pair" for the bytes inspected.
	Component               string
	Name                    string
	Location                ParamLocation
	Container               string
	Occurrence, Rank, Bytes int
	RankScore, Risk         float32
	Layers                  uint8
	Broken, Truncated       bool
	// FormPlus indicates an explicit '+' to space conversion while
	// framing the query or form. InferredPlus indicates that only the
	// decoder interpreted a literal plus as a potential space.
	FormPlus, InferredPlus bool
	NormalizedBytes        int // Decoded length, zero when there is no decoded track.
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
		if cap(t.spans) < n {
			t.spans = make([]HTTPFieldSpan, n)
		} else {
			t.spans = t.spans[:n]
			clear(t.spans)
		}
	}
	if cap(w.trace) < n {
		w.trace = make([]HTTPFieldTrace, n)
	} else {
		w.trace = w.trace[:n]
	}
}

func (w *HTTPRegionWorkspace) traceField(i int, score, risk float32) {
	b := &w.frame.batch
	f, m := &b.slots[i], &w.views.fields[i]
	if t := w.wireTrace; t != nil {
		t.spans[i] = t.locate(b.rawSlices[i], f, m)
	}
	w.trace[i] = HTTPFieldTrace{
		Component: [...]string{"value", "name", "pair"}[m.component],
		Name:      f.name, Location: f.loc, Container: traceContainer(f.loc, m.container),
		Bytes: len(b.rawSlices[i]), RankScore: score, Risk: risk, Layers: m.layers,
		Broken: m.broken, Truncated: m.truncated,
		FormPlus: m.formPlus,
	}
}

// HTTPFieldSpan identifies the half-open interval in the original request
// used for an admitted field, including any inspected name or separator.
// A zero-length interval means unavailable. No bytes are retained.
type HTTPFieldSpan struct {
	Start, End int
}

type httpWireTrace struct {
	raw   []byte
	spans []HTTPFieldSpan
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

func (t *httpWireTrace) locate(scanned []byte, f *httpParamRef, m *httpFieldMeta) HTTPFieldSpan {
	if len(scanned) == 0 || len(scanned) > len(t.raw) {
		return HTTPFieldSpan{}
	}
	ptr := unsafe.SliceData(scanned)
	if m.formPlus {
		// Form '+' replacement changes the address, never the length.
		// The original value (or the key of a joint span) is borrowed.
		ptr = unsafe.StringData(f.value)
		if m.component == httpPair {
			ptr = unsafe.StringData(f.name)
		}
	}
	// Only use the integer difference as a candidate index. Check actual
	// pointer identity even when equal-sized copies or duplicates exist.
	i := uintptr(unsafe.Pointer(ptr)) - uintptr(unsafe.Pointer(unsafe.SliceData(t.raw)))
	if i > uintptr(len(t.raw)-len(scanned)) || &t.raw[i] != ptr {
		return HTTPFieldSpan{}
	}
	return HTTPFieldSpan{int(i), int(i) + len(scanned)}
}
