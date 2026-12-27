//go:build minirehs_regions

package secvec

import "github.com/yaklang/minirehs/ragel"

// A percent spelling produced while admitting a field lives through its
// region callback. There is at most one pending value per logical lane.
// Skips can reuse the next free lane immediately. Compacted batches flush
// before wrapping, including when a visitor consumes several equal values.
// No request slice is retained. Consumers must ask the projection for
// their own acceptance policy and must not write the returned bytes.
type admissionLayer struct {
	owner *httpFieldMeta
	layer ragel.PercentProjection
	words ragel.LexicalCursor
	used  int
	data  [4096]byte
}

func (a *admissionLayer) release() {
	clear(a.data[:a.used])
	a.used = 0
	a.owner = nil
	a.layer = ragel.PercentProjection{}
}

// Only the entire, unmodified wire field may be committed here. The
// permissive plan preserves enough provenance for stricter proof plans.
func (w *HTTPRegionWorkspace) reserveLayer(m *httpFieldMeta, lane, n int) *admissionLayer {
	a := w.layers[lane]
	if a == nil {
		a = new(admissionLayer)
		w.layers[lane] = a
	}
	a.owner, a.used = m, max(a.used, min(len(a.data), n))
	m.pendingLayer = uint8(lane + 1)
	return a
}
