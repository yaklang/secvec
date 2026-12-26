//go:build minirehs_regions

package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"math/bits"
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

func (w *HTTPRegionWorkspace) traceLane(i int, sc *ragel.Scratch) {
	if uint(i) >= uint(len(w.execution)) {
		return
	}
	x := &w.execution[i]
	x.Minirehs = true
	x.Decoded = sc.Stats.HasDecoded
	x.Layers = sc.Stats.NestedLayers
	x.Route = "stream"
	if sc.MorphemeReady() {
		x.Morpheme = true
		x.Status = uint16(sc.Morpheme.Status)
		x.RawHits, x.NormHits = 0, 0
		for k, h := range sc.Morpheme.RawHits {
			x.RawHits += bits.OnesCount64(h)
			x.NormHits += bits.OnesCount64(sc.Morpheme.NormHits[k])
		}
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
		w.traceLane(i, sc)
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
