//go:build minirehs_regions

package secvec

import (
	"errors"

	"github.com/yaklang/minirehs/ragel"
)

// SetEdgeSampleLimit adds the first n admitted field ordinals to the
// diagnostic sample when CaptureInto is used. Values already selected by
// K are returned only once. Extra fields never enter a detector, a ranking
// heap or an exception rule. Zero disables the sample and releases buffers.
func (w *HTTPRegionWorkspace) SetEdgeSampleLimit(n int) error {
	if w == nil || n < 0 || n > 256 {
		return errors.New("secvec: edge sample limit must be in 0..256")
	}
	w.sampling = edgeSampling{limit: n}
	return nil
}

type edgeSampling struct {
	limit, active int
	slots         []edgeSampleSlot
	out           []HTTPRegion
}
type edgeSampleSlot struct {
	index   int
	prefix  [88]float32
	content ContentProfile
}

func (s *edgeSampling) retain(w *HTTPRegionWorkspace, index int, v *PVec2x, st *ragel.StreamStats, slot int, kept bool) {
	m := &w.views.fields[index]
	if m.component != httpValueOnly || m.broken || m.conflict || m.truncated || m.overflow {
		return
	}
	s.slots = append(s.slots, edgeSampleSlot{index: index})
	dst := &s.slots[len(s.slots)-1]
	copy(dst.prefix[:], v[:88])
	if kept {
		dst.content = w.content.values[slot].Raw
	} else {
		w.describeField(&dst.content, index, v, st)
	}
}

// Finalize peers only after all N fields have contributed to totals.
// Finish before releaseInput, while field names and group keys are live.
func (s *edgeSampling) finish(w *HTTPRegionWorkspace, route *httpTokenSketch, count float32) {
	var used [256]bool
	for i := range w.out {
		if j := w.out[i].Index; j < s.active {
			used[j] = true
		}
	}
	b := &w.frame.batch
	for j := range s.slots {
		src := &s.slots[j]
		i := src.index
		if used[i] {
			continue
		}
		f := b.slots[i]
		p := ParamSlot{Location: f.loc, Name: f.name}
		copy(p.Vec2x[:88], src.prefix[:])
		n := len(s.out)
		s.out = append(s.out, HTTPRegion{Index: i, Location: f.loc, Name: f.name})
		w.totals.finish(&w.views, i, &p, &w.budget.block, b, route, count, &s.out[n].Vector)
		// Compact in place. Every read precedes the overwriting write.
		if n < j {
			s.slots[n].content = src.content
		}
	}
}
