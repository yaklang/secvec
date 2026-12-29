package secvec

import (
	"sync"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
)

// Joined evidence is owned only by the transaction pool. It is never
// installed in a public parameter slot or transferred to a different key.
type assignmentPool struct {
	column           *ragel.FormJoin
	unavailable      bool
	rows             []PVec2x
	direct, overflow []int
}

var assignmentPlans = sync.OnceValues(func() ([2]*ragel.FormJoinPlan, error) {
	var out [2]*ragel.FormJoinPlan
	a, err := standaloneActions()
	if err != nil {
		return out, err
	}
	for i, kind := range [...]ragel.FlowKind{plans.FlowQuery, plans.FlowForm} {
		out[i], err = plans.Assignment(kind, a.plan)
		if err != nil {
			return out, err
		}
	}
	return out, nil
})

func (w *assignmentPool) reset() {
	w.unavailable = false
	w.direct, w.overflow, w.rows = w.direct[:0], w.overflow[:0], w.rows[:0]
}

func (w *assignmentPool) bind(cur *ragel.FormCursor, loc ParamLocation) error {
	p, err := assignmentPlans()
	if err != nil {
		return err
	}
	if w.column == nil {
		w.column = new(ragel.FormJoin)
	}
	plan := p[0]
	if loc == LocBody {
		plan = p[1]
	}
	return cur.Join(plan, w.column)
}

func (w *assignmentPool) record(slot int, overflow bool, start, end int) bool {
	o, ok := w.column.Output()
	if !ok {
		return false
	}
	f := o.Facts()
	a, ok := o.Actions()
	if !ok || f.RawStart != start || f.RawEnd != end {
		return false
	}
	actions, err := standaloneActions()
	if err != nil {
		return false
	}
	projected := actions.project(&f, a, o.ActionSpelling(), SensitivityBalanced)
	if !projected.Complete() {
		return false
	}
	w.rows = append(w.rows, PVec2x(projected.Vector))
	if overflow {
		w.overflow = recordAssignment(w.overflow, slot, len(w.rows))
	} else {
		w.direct = recordAssignment(w.direct, slot, len(w.rows))
	}
	return true
}

func recordAssignment(index []int, slot, seq int) []int {
	for len(index) <= slot {
		index = append(index, 0)
	}
	index[slot] = seq
	return index
}
func (w *assignmentPool) promote(from, to int) {
	if from < len(w.overflow) && w.overflow[from] != 0 {
		w.direct = recordAssignment(w.direct, to, w.overflow[from])
	}
}
func (w *assignmentPool) get(index []int, i int, regular *PVec2x) *PVec2x {
	if i < len(index) && index[i] != 0 {
		return &w.rows[index[i]-1]
	}
	return regular
}
