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
