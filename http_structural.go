//go:build minirehs_regions

package secvec

import (
	"errors"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
)

// HTTPStructureMode selects optional structural observation. Fast scalar
// lanes keep their existing arithmetic projections in every mode.
type HTTPStructureMode uint8

const (
	HTTPStructureOff       HTTPStructureMode = iota
	HTTPStructureSelected                    // use framing hints and a bounded prefix
	HTTPStructureAll                         // every nontrivial lane
	HTTPStructureAdaptive                    // strong opener, only suggested grammars
	HTTPStructureContainer                   // adaptive hints within structured body containers
)

// ParseHTTPStructureMode accepts the same modes as the offline exporters.
func ParseHTTPStructureMode(s string) (HTTPStructureMode, error) {
	switch s {
	case "", "off":
		return HTTPStructureOff, nil
	case "container":
		return HTTPStructureContainer, nil
	case "adaptive":
		return HTTPStructureAdaptive, nil
	case "selected":
		return HTTPStructureSelected, nil
	case "all":
		return HTTPStructureAll, nil
	}
	return HTTPStructureOff, errors.New("secvec: invalid HTTP structure mode")
}

// HTTPStructureOptions describes the optional syntax budget. MaxFields
// and MaxBytes apply only to the observer per request (zero for no
// additional cap). The per-track limits use minirehs defaults when zero.
// Visit receives detached values for observed fields, including evictions.
// It runs synchronously, in scan completion order. Do not reenter w.
// Adaptive and container modes default to 512 bytes and 128 tokens per track.
// Deferred and limited observations never indicate that a field is safe.
type HTTPStructureOptions struct {
	Mode                HTTPStructureMode
	MaxFields, MaxBytes int
	Track               ragel.SyntaxOptions
	Visit               func(index int, structure StructureProjection)
	// VisitInterpretation receives raw first, then the declared and
	// requested alternative readings once in FieldEncoding order for
	// each observed field. It enables FieldProfile. The index, timing
	// and coordinate system are the same as for Visit.
	VisitInterpretation func(index int, view Interpretation)
	// VisitFacts borrows the committed grammar, interpretations and field
	// role. It never enables additional transforms. Capture to retain them.
	VisitFacts func(index int, facts StructureFacts)
	// CookiePercent extends percent observation to simple cookie
	// values outside the existing argument plans. Both keep '+' literal.
	// The wire cookie remains authoritative unless the application's
	// encoding is known. See StructureProjection.FieldIsHypothesis.
	CookiePercent bool
}

// HTTPStructureStats accounts for structure collection before ranking.
// Raw for a field means bytes submitted after HTTP framing, dechunking,
// MIME decoding and application/x-www-form-urlencoded plus substitution.
// An unchanged field layer aliases raw. Its counts are logical view lengths.
type HTTPStructureStats struct {
	Admitted, Scalar, Deferred, BudgetSkipped, Observed int
	Limited, FieldErrors, MapLimits, Retained           int
	Bytes, Processed                                    [structureTracks]uint64
	SharedFields                                        int
}

// HTTPInnerStats counts fields once regardless of how many tracks or
// carriers matched. Retained counts matched fields that survived ranking.
type HTTPInnerStats struct {
	Observed, WithRegions, Matched, Limited, Retained int
}

type httpStructures struct {
	plan                 *ragel.FlowPlan
	load                 func(ragel.FlowOutput)
	suffix               ragel.Interpretations
	present              bool
	replay               rankObservations
	buffers              structureBuffers
	facts                ragel.SyntaxFacts
	readings             ragel.Interpretations
	options              HTTPStructureOptions
	stats                HTTPStructureStats
	global               StructuralVector
	inner                InnerVector
	innerStats           HTTPInnerStats
	values, names        []*StructureProjection
	current              *StructureProjection
	index, used, enabled int
}

func (w *HTTPRegionWorkspace) SetStructureOptions(o HTTPStructureOptions) error {
	if w == nil || o.Mode > HTTPStructureContainer || o.MaxFields < 0 || o.MaxBytes < 0 || o.Track.Field != ragel.FieldIdentity || o.Track.SuffixStart != 0 {
		return errors.New("secvec: invalid HTTP structure options (field decoding is selected by HTTP framing)")
	}
	if o.Mode == HTTPStructureOff {
		w.structure = nil
		return nil
	}
	if o.Track.Languages == 0 {
		o.Track.Languages = ragel.SyntaxAll
	}
	if o.VisitInterpretation != nil {
		o.Track.FieldProfile = true
	}
	if _, err := ragel.NewSyntaxState(o.Track, nil); err != nil {
		return err
	}
	program, err := compiledDetectorPlan()
	if err != nil {
		return err
	}
	plan, err := plans.HTTPFieldSyntax(program, o.Track, o.CookiePercent)
	if err != nil {
		return err
	}
	h := &httpStructures{options: o, index: -1, plan: plan}
	h.load = h.acceptSyntax
	w.structure = h
	return nil
}

// StructureSummary returns the component-wise peaks over all observed
// fields before selection, plus the coverage of this optional projection.
// Read results only after a successful detection or selection, and before
// changing options, reusing or closing the workspace.
// It has no effect on the detector's global or local classifiers.
func (w *HTTPRegionWorkspace) StructureSummary() (StructuralVector, HTTPStructureStats) {
	if w == nil || w.structure == nil {
		return StructuralVector{}, HTTPStructureStats{}
	}
	return w.structure.global, w.structure.stats
}

// StructureStats returns the same counters without copying the vector.
func (w *HTTPRegionWorkspace) StructureStats() HTTPStructureStats {
	if w == nil || w.structure == nil {
		return HTTPStructureStats{}
	}
	return w.structure.stats
}

// InnerSummary returns peaks before selection and coverage counts.
// Enable it through HTTPStructureOptions.Track.InnerLanguages.
func (w *HTTPRegionWorkspace) InnerSummary() (InnerVector, HTTPInnerStats) {
	if w == nil || w.structure == nil {
		return InnerVector{}, HTTPInnerStats{}
	}
	return w.structure.inner, w.structure.innerStats
}

// RegionStructure returns a detached projection by ranked position in
// Regions.Fields, with the same lifetime rules as StructureSummary.
// The bool is false for a scalar or an unobserved field.
func (w *HTTPRegionWorkspace) RegionStructure(position int) (StructureProjection, bool) {
	p, ok := w.borrowRegionStructure(position)
	if p == nil {
		return StructureProjection{}, false
	}
	return *p, ok
}

// Internal scoring only reads the current slot. Public callers still
// receive their own value, and no pointer survives a workspace reset.
func (w *HTTPRegionWorkspace) borrowRegionStructure(position int) (*StructureProjection, bool) {
	if w == nil || w.structure == nil || uint(position) >= uint(len(w.out)) {
		return nil, false
	}
	ranks := w.top.Finish()
	pool := w.structure.values
	if w.out[position].Identifier {
		position -= len(ranks)
		ranks = w.identifiers.top.Finish()
		pool = w.structure.names
	}
	if uint(position) >= uint(len(ranks)) || uint(ranks[position].Slot) >= uint(len(pool)) {
		return nil, false
	}
	p := pool[ranks[position].Slot]
	if p == nil {
		return nil, false
	}
	return p, p.Tracks[StructureRaw].Present
}

func (h *httpStructures) begin() {
	h.index, h.used, h.enabled = -1, 0, 0
	h.values, h.names = h.values[:0], h.names[:0]
	h.global = StructuralVector{}
	h.inner, h.innerStats = InnerVector{}, HTTPInnerStats{}
	h.stats = HTTPStructureStats{}
	h.present = false
}

// An optional observer can retain more source coordinates than the
// native detector. Extending its budget cannot authorize a new proof.
func nativeFieldMapped(field *ragel.FieldSyntax, enc ragel.FieldEncoding) bool {
	return field != nil && field.Encoding == enc && field.ErrorAt == -1 && !field.MapLimited &&
		field.EditRuns() <= ragel.MaxSyntaxEdits && field.Summary != nil
}

func (h *httpStructures) retain(slot, index int, name bool) {
	if h.replay.active {
		h.keepFacts(slot, index, name)
	}
	pool := &h.values
	if name {
		pool = &h.names
	}
	// Restore the slot pointer from the previous request when possible.
	// projectTracks clears the entire projection before filling it. Swapping
	// ownership on eviction avoids copying both the vector and the evidence.
	if slot == len(*pool) {
		if slot < cap(*pool) {
			*pool = (*pool)[:slot+1]
		} else {
			*pool = append(*pool, nil)
		}
	}
	if h.index == index {
		(*pool)[slot], h.current = h.current, (*pool)[slot]
	} else if p := (*pool)[slot]; p != nil && p.Tracks[StructureRaw].Present {
		*p = StructureProjection{}
	}
}

func (h *httpStructures) finish(values, names []ragel.RegionRank) {
	h.stats.Scalar = h.stats.Admitted - h.stats.Deferred - h.stats.BudgetSkipped - h.stats.Observed
	for _, r := range values {
		h.countRetained(h.values[r.Slot])
	}
	for _, r := range names {
		h.countRetained(h.names[r.Slot])
	}
}

func (h *httpStructures) countRetained(p *StructureProjection) {
	if p != nil && p.Tracks[StructureRaw].Present {
		h.stats.Retained++
		if p.Inner.Retained != 0 {
			h.innerStats.Retained++
		}
	}
}
