//go:build minirehs_regions

package secvec

import (
	"github.com/yaklang/minirehs/ragel"
)

// This is a projection of the path the detector actually took. Tracing
// must never force construction of a lazy morpheme or a second parse.
func (w *HTTPRegionWorkspace) initExecution(n int) {
	if cap(w.execution) < n {
		w.execution = make([]FieldExecution, n)
	} else {
		w.execution = w.execution[:n]
		clear(w.execution)
	}
}

func (w *HTTPRegionWorkspace) traceActivity(i int, a ragel.RegionActivity) {
	if uint(i) >= uint(len(w.execution)) {
		return
	}
	x := &w.execution[i]
	x.Minirehs, x.Decoded, x.Layers, x.Route = true, a.Decoded, a.Layers, "stream"
	if a.Morpheme {
		x.Morpheme, x.Status, x.RawHits, x.NormHits = true, a.Status, a.RawHits, a.DecodedHits
	}
}

func (w *HTTPRegionWorkspace) traceZero(i int) {
	if uint(i) >= uint(len(w.execution)) {
		return
	}
	x := &w.execution[i]
	x.ZeroSignal = true
	x.Route = "pre_stream"
	if x.Minirehs {
		x.Route = "post_stream"
	}
}

func (w *HTTPRegionWorkspace) traceObserved(i int, st *ragel.StreamStats) {
	if uint(i) >= uint(len(w.execution)) {
		return
	}
	if sc := w.embed.sc; sc != nil && st == &sc.Stats {
		w.traceActivity(i, sc.RegionActivity())
	} else if w.execution[i].Route == "" {
		w.execution[i].Route = "scalar"
	}
}

// forcedDifferences subtracts evidence on the same field only. An
// unrelated field cannot explain a missing lamp on this one.
func forcedDifferences(normal, forced []islandDiagFieldEntry) (dark LampMask) {
	for i := range forced {
		missing := forced[i].yieldMask
		if i < len(normal) {
			missing &^= normal[i].litMask
		}
		dark |= missing
	}
	return dark
}
