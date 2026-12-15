//go:build minirehs_regions

package secvec

import (
	"math/bits"

	"github.com/yaklang/minirehs/ragel"
)

// One bit per key role in each plane. Only fields with a partner in
// their own scope participate. An unrelated "value" cannot teach the
// model a new measurement type.
type businessValues [3]uint16

const (
	businessScalarValue = iota
	businessQuantity
	businessBoolean
)

const (
	eventTimeKey = 9
	readingKey   = 11
	quantityKey  = 13
)

var typedValueKeys = [...]int{eventTimeKey, readingKey, quantityKey}

// Let adjacent modes with identical keys compete on the value's role.
// Keep this subspace small. Most identifiers are deliberately invariant
// to string vs number representation. A missing partner adds no weight.
func (x businessValues) project(v *businessVector) {
	for kind, mask := range x {
		for i, key := range typedValueKeys {
			if mask&(1<<key) != 0 {
				v[bizTyped+kind*len(typedValueKeys)+i] = 1
			}
		}
	}
}

// Use the framer's scalar kind and existing morphology tracks. Numeric
// identifiers and textual identifiers are interchangeable. For time,
// measurement and quantity roles distinguish numeric from free text.
func (w *HTTPRegionWorkspace) businessValue(k int, m *httpFieldMeta, v *PVec2x, st *ragel.StreamStats) int {
	if m.businessScalar == 't' || m.businessScalar == 'f' {
		return businessBoolean
	}
	switch k {
	case eventTimeKey, readingKey, quantityKey:
		if m.businessScalar != 0 || v[DimNumericPurity] >= .9 {
			return businessQuantity
		}
		if st != nil {
			sc, flags := w.embed.sc, &w.engine.flags
			if k == eventTimeKey && sc.HasFlag(flags.morphCleanTimestamp) || st.HasDecoded && (sc.TrackHasFlag(ragel.TrackDecoded, flags.morphPureInt) || sc.TrackHasFlag(ragel.TrackDecoded, flags.morphPureFloat)) {
				return businessQuantity
			}
		}
	}
	return businessScalarValue
}

func (x *businessValues) add(other businessValues) {
	for i, mask := range other {
		x[i] |= mask
	}
}

// A mode can learn more than one value kind per role. Require independent
// groups for each kind, irrespective of how often a group repeats it.
func (x *businessValues) learn(groups []businessValues, assign []uint8, mode, minGroups int) {
	var counts [3][16]int
	for i, g := range groups {
		if int(assign[i]) != mode {
			continue
		}
		for kind, mask := range g {
			for ; mask != 0; mask &= mask - 1 {
				key := bits.TrailingZeros16(mask)
				counts[kind][key]++
				if counts[kind][key] >= minGroups {
					x[kind] |= 1 << key
				}
			}
		}
	}
}

func (x businessValues) mismatch(observed businessValues) HTTPBusinessSignals {
	// Observations include only paired keys. No learned kind for a key
	// means that none reached MinGroups, even in a well-supported center.
	var extra uint16
	for i, v := range observed {
		extra |= v &^ x[i]
	}
	var pairs HTTPBusinessSignals
	for mask := extra; mask != 0; mask &= mask - 1 {
		pairs |= 1 << (bits.TrailingZeros16(mask) / 2)
	}
	return pairs
}
