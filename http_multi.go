//go:build minirehs_regions

package secvec

import (
	"errors"
	"math"

	"github.com/yaklang/minirehs/ragel"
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
		Ranker: cfg.Ranker, Limits: cfg.Limits, Selection: cfg.Selection,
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
	v := r.Vector[128:]
	var sum float32
	for i := range r.Regions.Fields {
		f := &r.Regions.Fields[i]
		if f.Identifier {
			continue
		}
		weight := f.Rank*f.Rank + .0001
		sum += weight
		for j, x := range f.Vector[:48] {
			v[j] += weight * x
		}
		for j, x := range windowFeatures(f.Window) {
			v[48+j] += weight * x
		}
		for j, x := range f.Vector[56:DimHTTPParamSketchStart] {
			v[56+j] += weight * x
		}
	}
	if sum > 0 {
		inv := 1 / sum
		for j := range v {
			v[j] *= inv
		}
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

var globalMeans = [...]int{
	DimNumericPurity, DimAlphaIdentPurity, DimHashLike, DimB64JWTLike, DimStructuredLike, DimNaturalTextLike,
	DimPayloadLenLog, DimShannonEntropy, DimSymbolDensity, DimURLEncodeDensity, DimQuoteImbalance, DimBracketNesting,
}

// 0..39 and 60..87 retain independent peak activations. 40..47 summarize
// the densest raw windows. 48..59 describe average field morphology.
// risk is the maximum of [24,40), [64,76) and [84,88) after screening.
// The peaks start at zero, so a zero maximum cannot change those ranges.
func (g *HTTPGlobalVector) observe(v *PVec2x, loc ParamLocation, risk, evidence float32, window ragel.SyntaxWindow) {
	for i := 0; i < 24; i += 4 {
		g.peak4(v, i)
	}
	g.peak4(v, 60)
	for i := 76; i < 84; i += 4 {
		g.peak4(v, i)
	}
	if risk != 0 {
		for i := 24; i < 40; i += 4 {
			g.peak4(v, i)
		}
		for i := 64; i < 76; i += 4 {
			g.peak4(v, i)
		}
		g.peak4(v, 84)
	}
	if window.End != 0 {
		for j, x := range windowFeatures(window) {
			g[40+j] = max(g[40+j], x)
		}
	}
	for j, dim := range globalMeans {
		g[48+j] += v[dim]
	}
	i := locationIndex(loc)
	g[109+i] = max(g[109+i], evidence)
	if evidence >= .05 {
		g[114]++
	}
	if evidence >= .5 {
		g[115]++
	}
	if v[Dim2xMultiPrimConfirm] > 0 {
		g[116]++
	}
}

// 88..103 use the request part of the existing protocol block. 104..113
// hold per-location shares and evidence, followed by cross-field features.
// No route, host, header name or raw token identity is a model input.
func (g *HTTPGlobalVector) finish(w *HTTPRegionWorkspace, n int, count float32) {
	copy(g[88:104], w.budget.block[:16])
	g[117] = w.budget.block[Dim2xHTTPWAFBypassHdr-88]
	g[118], g[119] = count, httpBit(w.frame.batch.stats.Incomplete)
	if n == 0 {
		return
	}
	t := &w.totals
	inv := 1 / float32(n)
	for j := 48; j < 60; j++ {
		g[j] *= inv
	}
	for j, c := range t.counts {
		g[104+j] = float32(c) * inv
	}
	for j := 114; j <= 116; j++ {
		g[j] *= inv
	}
	g[120], g[121], g[122] = t.first, t.second, float32(t.sum/float64(n))
	g[123] = t.first - t.second
	g[124] = httpBit(n > t.groups)
	g[125] = httpBit(t.typeConflict)
	g[126] = float32(n-t.groups) * inv
	g[127] = clamp01(math.Log1p(float64(w.budget.used-t.identifierBytes)/float64(n)) / math.Log1p(4096))
}

// Four independent peak comparisons per iteration.
func (g *HTTPGlobalVector) peak4(v *PVec2x, i int) {
	g[i] = max(g[i], v[i])
	g[i+1] = max(g[i+1], v[i+1])
	g[i+2] = max(g[i+2], v[i+2])
	g[i+3] = max(g[i+3], v[i+3])
}

// Build from the actual request forest, including custom models. Only the
// filter owns this plan. Public embeddings always use the full pool.
const httpPoolBoundary = 16

type httpPoolPlan struct{ prefix, suffix httpPoolMask }

type httpPoolMask struct {
	dims   []uint8
	window bool
}

func planHTTPPool(trees [][]httpParamNode) (plan httpPoolPlan) {
	var seen [DimHTTPParamSketchStart]bool
	for i, tree := range trees {
		mask := &plan.prefix
		if i >= httpPoolBoundary {
			mask = &plan.suffix
		}
		for _, node := range tree {
			j := int(node.feature) - 128
			if uint(j) >= uint(len(seen)) || seen[j] {
				continue
			}
			if j >= 48 && j < 56 {
				mask.window = true
				for k := 48; k < 56; k++ {
					seen[k] = true
				}
				continue
			}
			mask.dims = append(mask.dims, uint8(j))
			seen[j] = true
		}
	}
	return plan
}

// Features have independent accumulators. Preserve field order and
// normalize each coordinate once, including the substituted window.
func (m *httpPoolMask) apply(r *HTTPMultiReport) {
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
