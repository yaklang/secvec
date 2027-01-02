//go:build minirehs_regions

package secvec

import (
	"errors"
	"math"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/featureplan"
	"github.com/yaklang/secvec/internal/fieldpool"
)

// HTTPGlobalVector is the request-wide view of all admitted regions, including
// unselected values. Its schema is separate from the legacy PVec2x schema.
type HTTPGlobalVector [128]float32

// HTTPMultiVector is the fixed-width readout of one global vector and a
// variable-length set of 128d field vectors. The eight opaque key-sketch
// coordinates from each field are excluded from the classifier.
type HTTPMultiVector [128 + DimHTTPParamSketchStart]float32

// HTTPMultiReport owns the pooled vector. Regions borrows input and worker
// storage exactly as SelectHTTPRegionsInto does.
type HTTPMultiReport struct {
	Vector  HTTPMultiVector
	Regions HTTPRegionReport
}

// Global returns a view of the 128 request-level coordinates.
func (r *HTTPMultiReport) Global() *HTTPGlobalVector { return (*HTTPGlobalVector)(r.Vector[:128]) }

// HTTPMultiConfig separates coverage budgets from ranking policy. Nil Ranker
// uses the original evidence score. DisableWindows is for ablation studies.
type HTTPMultiConfig struct {
	Limits         ragel.RegionLimits
	Selection      ragel.RegionSelection
	Ranker         *HTTPRegionRanker
	DisableWindows bool
	// Screening and trusted profile observations with a byte reservation.
	// MaxDecodeBytes caps each transfer,
	// content, charset and field decoding stage. For RPC the transport
	// Base64 and the sum of all message inflations each have their own
	// stage limit. Zero selects 128 KiB.
	// Limits.MaxBytes still bounds the sum of admitted field lengths.
	MaxDecodeBytes int
	// Set only when a trusted upstream already removed Content-Encoding.
	// Transfer framing and any Content-Length must match the supplied bytes.
	ContentDecoded bool
	// SparseActive is enabled by default in v0.4.2 for EmbedHTTPMultiInto,
	// FilterInto, ScreenInto and DetectInto. Set DisableSparseActive only
	// when explicitly benchmarking or testing legacy dense field pooling.
	SparseActive        bool
	DisableSparseActive bool
}

// EmbedHTTPMultiInto visits each nontrivial payload once. No response,
// document refocus or per-field decision model participates in this path.
func EmbedHTTPMultiInto(raw []byte, cfg HTTPMultiConfig, w *HTTPRegionWorkspace) (HTTPMultiReport, error) {
	r, err := prepareHTTPMulti(raw, cfg, w)
	if err == nil {
		r.pool()
	}
	return r, err
}

func prepareHTTPMulti(raw []byte, cfg HTTPMultiConfig, w *HTTPRegionWorkspace) (HTTPMultiReport, error) {
	if len(raw) == 0 {
		return HTTPMultiReport{}, errors.New("secvec: empty HTTP request")
	}
	fields, err := selectHTTPRegionsInto(raw, HTTPRegionConfig{
		Ranker:              cfg.Ranker,
		Limits:              cfg.Limits,
		Selection:           cfg.Selection,
		SparseActive:        !cfg.DisableSparseActive,
		DisableSparseActive: cfg.DisableSparseActive,
	}, w, true, !cfg.DisableWindows)
	if err != nil {
		return HTTPMultiReport{}, err
	}
	report := HTTPMultiReport{Regions: fields}
	copy(report.Vector[:128], w.global[:])
	return report, nil
}

// The local summary is a weighted mean over retained value regions. A positive
// floor handles all-zero ranks. Window features remain associated with
// their own payload, including when a higher-ranked field evicts a slot.
func (r *HTTPMultiReport) pool() {
	var pool httpFieldPool
	v := (*[120]float32)(r.Vector[128:])
	for i := range r.Regions.Fields {
		f := &r.Regions.Fields[i]
		if !f.Identifier {
			pool.add(v, &f.Vector, f.Rank, f.Window)
		}
	}
	pool.finish(v)
}

type httpFieldPool struct{ sum float32 }

func (p *httpFieldPool) add(v *[120]float32, field *HTTPParamVector, rank float32, w ragel.SyntaxWindow) {
	weight := rank*rank + .0001
	p.sum += weight
	window := windowFeatures(w)
	fieldpool.Add(v, (*[128]float32)(field), &window, weight)
}

func (p *httpFieldPool) finish(v *[120]float32) {
	if p.sum > 0 {
		fieldpool.Scale(v, 1/p.sum)
	}
}

func mergeWindowMax(dst *[8]uint8, w ragel.SyntaxWindow) {
	if w.Quotes > dst[0] {
		dst[0] = w.Quotes
	}
	if w.Brackets > dst[1] {
		dst[1] = w.Brackets
	}
	if w.Escapes > dst[2] {
		dst[2] = w.Escapes
	}
	if w.Operators > dst[3] {
		dst[3] = w.Operators
	}
	if w.Separators > dst[4] {
		dst[4] = w.Separators
	}
	if w.Spaces > dst[5] {
		dst[5] = w.Spaces
	}
	if w.Controls > dst[6] {
		dst[6] = w.Controls
	}
	if w.Punctuation > dst[7] {
		dst[7] = w.Punctuation
	}
}

func windowFeatures(w ragel.SyntaxWindow) [8]float32 {
	// Scale counts by fixed window width so tiny tails cannot dominate.
	const scale = 1.0 / 64
	return [8]float32{
		float32(w.Quotes) * scale, float32(w.Brackets) * scale, float32(w.Escapes) * scale, float32(w.Operators) * scale,
		float32(w.Separators) * scale, float32(w.Spaces) * scale, float32(w.Controls) * scale, float32(w.Punctuation) * scale,
	}
}

// 0..39 and 60..87 retain independent peak activations. 40..47 summarize
// the densest raw windows. 48..59 describe average field morphology.
// risk is the maximum of [24,40), [64,76) and [84,88) after screening.
// The peaks start at zero, so a zero maximum cannot change those ranges.
func (g *HTTPGlobalVector) observe(v *PVec2x, loc ParamLocation, risk, evidence float32, window ragel.SyntaxWindow) {
	g.observeSelected(v, loc, risk, evidence, window, nil)
}

func (g *HTTPGlobalVector) observeSelected(v *PVec2x, loc ParamLocation, risk, evidence float32, window ragel.SyntaxWindow, peaks *httpPeakPlan) {
	(*httpShapeMoments)(g[:88]).observe((*[5]float32)(g[109:114]), (*[3]float32)(g[114:117]), nil, v, loc, risk, evidence, window, peaks)
}

// These are sufficient statistics over all admitted fields, in arrival
// order, before any normalization or sparse reconciliation. The leading
// indices match the upstream payload schema for compiled peak selection.
type httpShapeMoments [88]float32

func (g *httpShapeMoments) observe(best *[5]float32, hits *[3]float32, winMax *[8]uint8, v *PVec2x, loc ParamLocation, risk, evidence float32, window ragel.SyntaxWindow, peaks *httpPeakPlan) {
	// Fixed indices keep independent field peaks and means in registers.
	// The 12 sums still accumulate one field at a time in visitor order.
	g.peak4(v, 0)
	g.peak4(v, 4)
	g.peak4(v, 8)
	g.peak4(v, 12)
	g.peak4(v, 16)
	g.peak4(v, 20)
	g[48] += v[DimNumericPurity]
	g[49] += v[DimAlphaIdentPurity]
	g[50] += v[DimHashLike]
	g[51] += v[DimB64JWTLike]
	g[52] += v[DimStructuredLike]
	g[53] += v[DimNaturalTextLike]
	g[54] += v[DimPayloadLenLog]
	g[55] += v[DimShannonEntropy]
	g[56] += v[DimSymbolDensity]
	g[57] += v[DimURLEncodeDensity]
	g[58] += v[DimQuoteImbalance]
	g[59] += v[DimBracketNesting]
	if peaks == nil {
		g.peak4(v, 60)
		g.peak4(v, 76)
		g.peak4(v, 80)
	} else {
		n := peaks.always
		if risk != 0 {
			n = peaks.total
		}
		for _, j := range peaks.dims[:n] {
			g[j] = max(g[j], v[j])
		}
	}
	if risk != 0 {
		for i := 24; i < 40; i += 4 {
			g.peak4(v, i)
		}
		if peaks == nil {
			for i := 64; i < 76; i += 4 {
				g.peak4(v, i)
			}
			g.peak4(v, 84)
		}
	}
	if window.End != 0 {
		if winMax != nil {
			mergeWindowMax(winMax, window)
		} else {
			for j, x := range windowFeatures(window) {
				g[40+j] = max(g[40+j], x)
			}
		}
	}

	i := locationIndex(loc)
	best[i] = max(best[i], evidence)
	if evidence >= .05 {
		hits[0]++
	}
	if evidence >= .5 {
		hits[1]++
	}
	if v[Dim2xMultiPrimConfirm] > 0 {
		hits[2]++
	}
}

func (g *httpShapeMoments) observeZeroRiskAt(best *[5]float32, hits *[3]float32, winMax *[8]uint8, v *PVec2x, locIdx int, evidence float32, window ragel.SyntaxWindow, peaks *httpPeakPlan) {
	g.peak4(v, 0)
	g.peak4(v, 4)
	g.peak4(v, 8)
	g.peak4(v, 12)
	g.peak4(v, 16)
	g.peak4(v, 20)
	g[48] += v[DimNumericPurity]
	g[49] += v[DimAlphaIdentPurity]
	g[50] += v[DimHashLike]
	g[51] += v[DimB64JWTLike]
	g[52] += v[DimStructuredLike]
	g[53] += v[DimNaturalTextLike]
	g[54] += v[DimPayloadLenLog]
	g[55] += v[DimShannonEntropy]
	g[56] += v[DimSymbolDensity]
	g[57] += v[DimURLEncodeDensity]
	g[58] += v[DimQuoteImbalance]
	g[59] += v[DimBracketNesting]
	if peaks == nil {
		g.peak4(v, 60)
		g.peak4(v, 76)
		g.peak4(v, 80)
	} else if peaks.always == 4 {
		d0, d1, d2, d3 := peaks.dims[0], peaks.dims[1], peaks.dims[2], peaks.dims[3]
		g[d0] = max(g[d0], v[d0])
		g[d1] = max(g[d1], v[d1])
		g[d2] = max(g[d2], v[d2])
		g[d3] = max(g[d3], v[d3])
	} else {
		for _, j := range peaks.dims[:peaks.always] {
			g[j] = max(g[j], v[j])
		}
	}
	if window.End != 0 {
		mergeWindowMax(winMax, window)
	}
	best[locIdx] = max(best[locIdx], evidence)
	if evidence >= .05 {
		hits[0]++
	}
	if evidence >= .5 {
		hits[1]++
	}
}

func (g *httpShapeMoments) observeScalarAt(winMax *[8]uint8, v *PVec2x, window ragel.SyntaxWindow, peaks *httpPeakPlan) {
	g.peak4(v, 0)
	g[DimNaturalTextLike] = max(g[DimNaturalTextLike], v[DimNaturalTextLike])
	g.peak4(v, 8)
	g.peak4(v, 12)
	g[DimHeadTailDiverge] = max(g[DimHeadTailDiverge], v[DimHeadTailDiverge])
	g[48] += v[DimNumericPurity]
	g[49] += v[DimAlphaIdentPurity]
	g[50] += v[DimHashLike]
	g[51] += v[DimB64JWTLike]
	g[53] += v[DimNaturalTextLike]
	g[54] += v[DimPayloadLenLog]
	g[55] += v[DimShannonEntropy]
	g[56] += v[DimSymbolDensity]
	if peaks == nil || peaks.hasCleanStruct {
		g[Dim2xSuppressCleanStruct] = max(g[Dim2xSuppressCleanStruct], v[Dim2xSuppressCleanStruct])
	}
	if window.End != 0 {
		mergeWindowMax(winMax, window)
	}
}

func (g *httpShapeMoments) observeZeroRisk(best *[5]float32, hits *[3]float32, winMax *[8]uint8, v *PVec2x, loc ParamLocation, evidence float32, window ragel.SyntaxWindow, peaks *httpPeakPlan) {
	g.observeZeroRiskAt(best, hits, winMax, v, locationIndex(loc), evidence, window, peaks)
}

// 88..103 use the request part of the existing protocol block. 104..113
// hold per-location shares and evidence, followed by cross-field features.
// No route, host, header name or raw token identity is a model input.
func (g *HTTPGlobalVector) finish(w *HTTPRegionWorkspace, n int, count float32) {
	var c httpGlobalContext
	c.capture(w, n, count)
	c.project(g)
}

func (c *httpGlobalContext) project(g *HTTPGlobalVector) {
	n := c.fields
	copy(g[88:104], c.request[:])
	if c.sparseActive {
		g[89] = clamp01(math.Log1p(float64(c.zeroSignalValues)) / math.Log1p(256))
		g[90] = clamp01(math.Log1p(float64(c.zeroSignalBytes)) / math.Log1p(65536))
	}
	g[117] = c.anomaly
	g[118], g[119] = c.count, httpBit(c.incomplete)
	if n == 0 {
		return
	}
	t := &c.totals
	// Splitting a Cookie header creates several values from a single
	// metadata field. When only unranked Cookie fragments survive sparse
	// selection, include their surrounding header context. Never let a
	// skipped header alter the window of an independently active field.
	active := n - c.zeroSignalValues
	if c.sparseActive && c.collectWindows && t.first == 0 && active > 0 && active == c.activeCookieValues && c.zeroSignalValues != 0 {
		const scale = 1.0 / 64
		for i, x := range c.zeroSigWinMax {
			if x != 0 {
				if v := float32(x) * scale; v > g[40+i] {
					g[40+i] = v
				}
			}
		}
	}
	inv := 1 / float32(n)
	if active > 0 {
		if c.sparseActive && c.zeroSignalValues > 0 {
			for idx := 0; idx < 6; idx++ {
				if c.zeroSigPeaks[idx] > g[idx] {
					g[idx] = c.zeroSigPeaks[idx]
				}
				g[48+idx] += c.zeroSigSums[idx]
			}
			if c.zeroSigPeaks[DimPayloadLenLog] > g[DimPayloadLenLog] {
				g[DimPayloadLenLog] = c.zeroSigPeaks[DimPayloadLenLog]
			}
			if c.zeroSigPeaks[DimShannonEntropy] > g[DimShannonEntropy] {
				g[DimShannonEntropy] = c.zeroSigPeaks[DimShannonEntropy]
			}
			g[54] += c.zeroSigSums[6]
			g[55] += c.zeroSigSums[7]
		}
		for j := 48; j < 60; j++ {
			g[j] *= inv
		}
		for j := 114; j <= 116; j++ {
			g[j] *= inv
		}
		g[122] = float32(t.sum / float64(n))
	} else {
		clear(g[48:60])
		clear(g[114:117])
		g[122] = 0
	}
	for j, c := range t.counts {
		g[104+j] = float32(c) * inv
	}
	g[120], g[121] = t.first, t.second
	g[123] = t.first - t.second
	g[124] = httpBit(n > t.groups)
	g[125] = httpBit(t.typeConflict)
	g[126] = float32(n-t.groups) * inv
	g[127] = clamp01(math.Log1p(float64(c.used-t.identifierBytes)/float64(n)) / math.Log1p(4096))
}

// Four independent peak comparisons per iteration.
func (g *httpShapeMoments) peak4(v *PVec2x, i int) {
	g[i] = max(g[i], v[i])
	g[i+1] = max(g[i+1], v[i+1])
	g[i+2] = max(g[i+2], v[i+2])
	g[i+3] = max(g[i+3], v[i+3])
}

// Compile against the actual forest. A small set of selected higher
// peaks is cheaper than the unrolled full update. Global means, field
// maxima and policy observations have other readers and stay independent.
type httpPeakPlan struct {
	dims           [8]uint8
	always, total  int
	hasCleanStruct bool
}

type httpPoolPlan struct {
	first int // earliest possible exit for the paired request cuts
	peaks *httpPeakPlan
	steps []httpFeatureStep
	dense bool
}

func planHTTPPool(low, high *httpTreeCut) (plan httpPoolPlan) {
	if featureplan.Eager {
		return httpPoolPlan{dense: true}
	}
	p := featureplan.Compile(len(HTTPMultiVector{}), low.forest.trees, splitFeature)
	plan.peaks = planHTTPPeaks(p.Mask)
	plan.first = low.firstPossibleExit(high)
	plan.steps = poolSteps(p, plan.first)
	// Gathering dozens of columns in multiple passes loses to one
	// contiguous vector fold, even if a few columns are unreferenced.
	if len(plan.steps) > 0 && plan.steps[0].before == 0 && len(plan.steps[0].dims) >= 24 {
		plan.dense = true
		plan.steps = nil
	}
	return plan
}

func planHTTPPeaks(mask featureplan.FeatureMask) *httpPeakPlan {
	var p httpPeakPlan
	for _, span := range [][2]int{{60, 64}, {76, 84}, {64, 76}, {84, 88}} {
		for j := span[0]; j < span[1]; j++ {
			if mask.Has(j) {
				if p.total == len(p.dims) {
					return nil
				}
				p.dims[p.total] = uint8(j)
				p.total++
			}
		}
		if span[0] == 76 {
			p.always = p.total
		}
	}
	for _, j := range p.dims[:p.always] {
		if j == Dim2xSuppressCleanStruct {
			p.hasCleanStruct = true
		}
	}
	return &p
}

func poolSteps(p featureplan.Plan, stop int) (steps []httpFeatureStep) {
	// Coalesce the prefix for which the bounds preclude any return.
	// After that, compute each new coordinate immediately before the
	// first reachable block that can use it. Window outputs are a unit.
	window := false
	for b, group := range p.First {
		at := b * featureplan.BlockSize
		if at < stop {
			at = 0
		}
		for _, col := range group {
			j := int(col) - 128
			if j < 0 {
				continue
			}
			isWindow := j >= 48 && j < 56
			if isWindow && window {
				continue
			}
			if len(steps) == 0 || steps[len(steps)-1].before != at {
				steps = append(steps, httpFeatureStep{before: at})
			}
			step := &steps[len(steps)-1]
			if isWindow {
				step.window = true
				window = true
			} else {
				step.dims = append(step.dims, uint8(j))
			}
		}
	}
	return steps
}

// Features have independent accumulators. Preserve field order and
// normalize each coordinate once, including the substituted window.
func (m *httpFeatureStep) apply(r *HTTPMultiReport) {
	if len(m.dims) == 0 && !m.window {
		return
	}
	v := r.Vector[128:]
	var sum float32
	for i := range r.Regions.Fields {
		f := &r.Regions.Fields[i]
		if f.Identifier {
			continue
		}
		weight := f.Rank*f.Rank + .0001
		sum += weight
		for _, j := range m.dims {
			v[j] += weight * f.Vector[j]
		}
		if m.window {
			for j, x := range windowFeatures(f.Window) {
				v[48+j] += weight * x
			}
		}
	}
	if sum > 0 {
		inv := 1 / sum
		for _, j := range m.dims {
			v[j] *= inv
		}
		if m.window {
			for j := 48; j < 56; j++ {
				v[j] *= inv
			}
		}
	}
}
