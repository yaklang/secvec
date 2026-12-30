//go:build minirehs_regions

package secvec

import "reflect"

// HTTPReuseStatus is a detached diagnostic. It carries neither cached
// fields nor handles to any projection. SharedMask covers all arena slots.
type HTTPReuseStatus struct {
	MemoEnabled, SharingEnabled                       bool
	MemoAllocated, MemoMetadataClear, MemoValuesClear bool
	MemoPages                                         int
	SharingAllocated, SharingActive, SharingClear     bool
	Reused                                            int
	SharedMask                                        uint64
}

// ReuseStatus checks retained capacity and erasure after delivery.
// Only call it on an idle workspace. It inspects all allocated pages.
func (w *HTTPRegionWorkspace) ReuseStatus() HTTPReuseStatus {
	s := HTTPReuseStatus{MemoEnabled: reuseNeutralValues, SharingEnabled: reuseHTTPValues, SharingClear: true, MemoMetadataClear: true, MemoValuesClear: true}
	if w == nil {
		return s
	}
	if w.neutral != nil {
		m := w.neutral.Status()
		s.MemoAllocated, s.MemoPages = true, m.Pages
		s.MemoMetadataClear, s.MemoValuesClear = m.MetadataClear, m.ValuesClear
	}
	if p := w.sharedPrefixes; p != nil {
		s.SharingAllocated, s.SharingActive = true, p.active
		s.Reused, s.SharedMask = p.reused, p.slotMask
		s.SharingClear = reflect.ValueOf(&p.slots).Elem().IsZero()
	}
	return s
}
