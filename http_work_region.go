//go:build minirehs_regions

package secvec

import "github.com/yaklang/minirehs/ragel"

// ObserveWork attaches a measurement to one worker. The minirehs_observe
// build tag is required. Call between messages and use nil to detach.
func (w *HTTPRegionWorkspace) ObserveWork(m *HTTPWork) bool {
	if !ragel.WorkEnabled || w == nil {
		return false
	}
	w.work = m
	return true
}

func (w *HTTPRegionWorkspace) beginWork(b *httpParamBatch, n int) {
	m := w.work
	m.begin(n)
	b.regions.work = m
	w.embed.islands.work = m
	if !w.scanner.ObserveWork(m.event) {
		m.add("observer-unavailable", "", n)
		m.ledger.Unknown(n)
	}
}

func (w *HTTPRegionWorkspace) finishWork() {
	w.scanner.ObserveWork(nil)
	w.embed.islands.work = nil
	w.budget.work = nil
	w.work.close()
}
