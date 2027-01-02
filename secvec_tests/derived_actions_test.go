package secvec_tests

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
	"github.com/yaklang/secvec/projector"
	"testing"
)

// Capture only the declared facts used by the independent oracle. No scanner
// or borrowed action handle survives the callback.
type observedActionTrack struct {
	stats ragel.StreamStats
	views ragel.DerivedViews
	flags map[ragel.TrackKind]map[string]bool
}

func readActionTracks(t *testing.T, c *ragel.ClosedActions, b []byte, names ...string) (r observedActionTrack) {
	t.Helper()
	err := c.ScanDerived(b, func(a ragel.FlowActions, v ragel.DerivedViews) {
		r.views, r.stats = v, a.Statistics()
		if len(names) == 0 {
			return
		}
		r.flags = make(map[ragel.TrackKind]map[string]bool, 2)
		for _, tr := range []ragel.TrackKind{ragel.TrackRaw, ragel.TrackDecoded} {
			r.flags[tr] = make(map[string]bool, len(names))
			for _, name := range names {
				r.flags[tr][name] = namedFlag(t, a, tr, name)
			}
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	return
}

// Use separate byte windows as the reference for the fused rolling sketch.
// In particular the 4-gram is accumulated before the 3-gram ending at the
// same position. The order affects the exact float bits.
func referenceSketch12(raw []byte) (out [secvec.SketchDimCount]float32) {
	lower := func(b byte) byte {
		if b >= 'A' && b <= 'Z' {
			return b + 'a' - 'A'
		}
		return b
	}
	add := func(h uint64, shift uint, weight float32) {
		if h>>shift&1 != 0 {
			weight = -weight
		}
		out[h%uint64(len(out))] += weight
	}
	if len(raw) < 3 {
		if len(raw) == 0 {
			return
		}
		h := uint64(0x9e3779b97f4a7c15)
		for _, b := range raw {
			h = (h ^ uint64(lower(b))) * 0xbf58476d1ce4e5b9
		}
		add(h, 4, 1)
		return
	}
	for end := 3; end <= len(raw); end++ {
		g := uint64(lower(raw[end-3]))<<16 | uint64(lower(raw[end-2]))<<8 | uint64(lower(raw[end-1]))
		if end >= 4 {
			h := ((uint64(lower(raw[end-4]))<<24 | g) ^ 0x9e3779b97f4a7c15) * 0x94d049bb133111eb
			add(h^h>>29, 6, .75)
		}
		h := (g ^ 0x517cc1b727220a95) * 0xbf58476d1ce4e5b9
		h = (h ^ h>>27) * 0x94d049bb133111eb
		add(h^h>>31, 5, 1)
	}
	projector.NormalizeSketch(&out)
	return
}
