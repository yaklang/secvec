//go:build minirehs_regions

package secvec

import (
	"errors"
	"slices"

	"github.com/yaklang/minirehs/ragel"
)

// HTTPGlobalFacts records statistics across all admitted values, including
// unranked ones. Peaks and running sums are accumulated in delivery order.
// A global classifier that subscribed to only selected peaks cannot export
// a complete snapshot.
type HTTPGlobalFacts struct {
	shape    httpShapeMoments
	winMax   [8]uint8
	evidence [5]float32
	hits     [3]float32
	context  httpGlobalContext
	complete bool
}

type httpGlobalContext struct {
	request                                  [16]float32
	anomaly, count                           float32
	totals                                   httpFieldTotals
	fields, used, activeCookieValues         int
	zeroSignalValues, zeroSignalBytes        int
	zeroSigSums                              [8]float32
	zeroSigPeaks                             [10]float32
	zeroSigWinMax                            [8]uint8
	sparseActive, collectWindows, incomplete bool
}

func (c *httpGlobalContext) capture(w *HTTPRegionWorkspace, n int, count float32) {
	copy(c.request[:], w.budget.block[:16])
	c.anomaly = w.budget.block[Dim2xHTTPWAFBypassHdr-88]
	c.incomplete = w.frame.batch.stats.Incomplete
	c.count, c.fields, c.used, c.totals = count, n, w.budget.used, w.totals
	c.sparseActive, c.collectWindows = w.sparseActive, w.collectWindows
	c.activeCookieValues, c.zeroSignalValues, c.zeroSignalBytes = w.activeCookieValues, w.zeroSignalValues, w.zeroSignalBytes
	c.zeroSigWinMax, c.zeroSigSums, c.zeroSigPeaks = w.zeroSigWinMax, w.zeroSigSums, w.zeroSigPeaks
}

func (f *HTTPGlobalFacts) project(g *HTTPGlobalVector) {
	copy(g[:88], f.shape[:])
	const scale = 1.0 / 64
	for j, x := range f.winMax {
		if x != 0 {
			if v := float32(x) * scale; v > g[40+j] {
				g[40+j] = v
			}
		}
	}
	clear(g[104:])
	copy(g[109:114], f.evidence[:])
	copy(g[114:117], f.hits[:])
	f.context.project(g)
}

// ProjectInto applies sparse reconciliation and request-wide normalization.
// Incomplete coverage is a model input, separate from missing observations.
func (f *HTTPGlobalFacts) ProjectInto(dst *HTTPGlobalVector) bool {
	if f == nil || dst == nil || !f.complete {
		return false
	}
	f.project(dst)
	return true
}

// HTTPInspectionFacts exposes the same projection inputs as InspectInto,
// with value observations in value-rank order. It contains no wire data,
// engine handles, normalized global vector or pooled result.
type HTTPInspectionFacts struct {
	Global HTTPGlobalFacts
	fields []HTTPParamFacts
	ranks  []httpRankInput
	values []HTTPValueFacts
}

type httpRankInput struct {
	score      float32
	window     ragel.SyntaxWindow
	identifier bool
	structure  *StructureObservation
	joint      bool
}

// Capture detaches the ordered slots from their originating workspace.
func (f HTTPInspectionFacts) Capture() HTTPInspectionFacts {
	f.fields = slices.Clone(f.fields)
	f.ranks = slices.Clone(f.ranks)
	for i := range f.ranks {
		if p := f.ranks[i].structure; p != nil {
			dst := new(StructureObservation)
			dst.Capture(p.Facts())
			f.ranks[i].structure = dst
		}
	}
	f.values = slices.Clone(f.values)
	return f
}

func (f *HTTPInspectionFacts) FieldCount() int { return len(f.fields) }
func (f *HTTPInspectionFacts) ValueCount() int { return len(f.values) }

// Parameter returns a value snapshot for either a retained value or name.
func (f *HTTPInspectionFacts) Parameter(i int) (HTTPParamFacts, bool) {
	if f == nil || uint(i) >= uint(len(f.fields)) {
		return HTTPParamFacts{}, false
	}
	return f.fields[i], true
}

// Selection returns the score, raw syntax window, and name-only flag of a
// retained parameter. Its last result reports whether the slot exists.
func (f *HTTPInspectionFacts) Selection(i int) (float32, ragel.SyntaxWindow, bool, bool) {
	if f == nil || uint(i) >= uint(len(f.ranks)) {
		return 0, ragel.SyntaxWindow{}, false, false
	}
	r := f.ranks[i]
	return r.score, r.window, r.identifier, true
}

func (f *HTTPInspectionFacts) Value(i int) (HTTPValueFacts, bool) {
	if f == nil || uint(i) >= uint(len(f.values)) {
		return HTTPValueFacts{}, false
	}
	return f.values[i], true
}

// ProjectInto replays the ordered weighted reduction from detached inputs.
// No destination coordinates are published if a required observation is absent.
func (f *HTTPInspectionFacts) ProjectInto(dst *HTTPMultiVector) bool {
	if f == nil || dst == nil || len(f.fields) != len(f.ranks) {
		return false
	}
	var out HTTPMultiVector
	if !f.Global.ProjectInto((*HTTPGlobalVector)(out[:128])) {
		return false
	}
	v := (*[120]float32)(out[128:])
	var pool httpFieldPool
	for i := range f.ranks {
		r := &f.ranks[i]
		if r.identifier {
			continue
		}
		var p HTTPParamVector
		if !f.fields[i].ProjectInto(&p) {
			return false
		}
		pool.add(v, &p, r.score, r.window)
	}
	pool.finish(v)
	*dst = out
	return true
}

// InspectFactsInto requests field, value and global observations during a
// single inspection. Use Capture before reusing w to retain all inputs.
func (m *HTTPMultiModel) InspectFactsInto(raw []byte, cfg HTTPMultiConfig, profile *HTTPProfile, w *HTTPRegionWorkspace) (HTTPValueReport, HTTPInspectionFacts, error) {
	if w == nil {
		return HTTPValueReport{}, HTTPInspectionFacts{}, errors.New("secvec: HTTP region workspace required")
	}
	if done := w.keepStructures(); done != nil {
		defer done()
	}
	v := &w.views
	v.snapshot = true
	v.observed = v.observed[:0]
	defer func() { v.snapshot = false }()
	report, values, err := m.InspectValueFactsInto(raw, cfg, profile, w)
	if err != nil {
		return report, HTTPInspectionFacts{}, err
	}
	if len(v.observed) != len(report.Regions.Fields) {
		return report, HTTPInspectionFacts{}, errors.New("secvec: incomplete ranked field observations")
	}
	w.bindRanks(report.Regions.Fields)
	return report, HTTPInspectionFacts{Global: w.aggregate, fields: v.observed, ranks: w.rankInputs, values: values}, nil
}
