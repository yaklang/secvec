package secvec

import (
	"sync"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
	"github.com/yaklang/secvec/projector"
)

// The transaction and parameter models can select the same assignment.
// A value-only dissection keeps its own operand. Both projections belong
// to the same field and neither can be transferred to another key.
type pendingColumn struct {
	id    int
	field projector.Field
}

type assignmentPool struct {
	properties       *ragel.PropertyTokens
	list             ragel.ListColumn
	tokens           *ragel.TokenColumn
	delayed          []pendingColumn
	joined, values   *payloadFold
	column           *ragel.FormJoin
	operand          *ragel.FormOperand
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
	w.delayed = w.delayed[:0]
	w.direct, w.overflow, w.rows = w.direct[:0], w.overflow[:0], w.rows[:0]
}

func (w *assignmentPool) bind(cur *ragel.FormCursor, loc ParamLocation, limit int, modelFields bool) error {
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
	if err := cur.Join(plan, w.column); err != nil {
		return err
	}
	actions, err := standaloneActions()
	if err != nil {
		return err
	}
	if w.joined == nil {
		w.joined = new(payloadFold)
	}
	w.column.BindFold(w.joined.bind(actions, SensitivityBalanced, nil, nil))
	if limit <= 0 {
		return nil
	}
	get := operandPlans
	if modelFields {
		get = parameterOperands
	}
	operands, err := get()
	if err != nil {
		return err
	}
	if w.operand == nil {
		w.operand = new(ragel.FormOperand)
	}
	j := 0
	if loc == LocBody {
		j = 1
	}
	if err := cur.SubscribeOperand(operands[j], w.operand, limit); err != nil {
		return err
	}
	if w.values == nil {
		w.values = new(payloadFold)
	}
	w.operand.BindFold(w.values.bind(actions, SensitivityBalanced, nil, nil))
	return nil
}

func (w *assignmentPool) record(slot int, overflow bool, start, end int) bool {
	o, ok := w.column.Output()
	if !ok {
		return false
	}
	f := o.Facts()
	_, ok = o.Actions()
	if !ok || f.RawStart != start || f.RawEnd != end {
		return false
	}
	if w.joined == nil {
		return false
	}
	projected := w.joined.main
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

var operandPlans = sync.OnceValues(func() ([2]*ragel.FormOperandPlan, error) {
	var out [2]*ragel.FormOperandPlan
	a, err := parameterActions()
	if err != nil {
		return out, err
	}
	for i, k := range [...]ragel.FlowKind{plans.FlowQuery, plans.FlowForm} {
		out[i], err = plans.Operand(k, a)
		if err != nil {
			return out, err
		}
	}
	return out, nil
})

var parameterOperands = sync.OnceValues(func() ([2]*ragel.FormOperandPlan, error) {
	plans, err := operandPlans()
	if err == nil {
		for i, p := range plans {
			plans[i] = p.UnlessJoined()
		}
	}
	return plans, err
})

// commitOperand consumes a physical value exactly once. A failed result
// remains explicitly unavailable. It must never fall back to a byte scan.
func (b *httpParamBatch) commitOperand(i, start, end int, o ragel.FlowOutput) {
	b.commitColumn(i, start, end, o, false)
}

// A delayed field is addressed in its own ordinal space until all
// physical slots in the message are known. The payload is never returned
// to the input queue, even if the observation could not be completed.
func (b *httpParamBatch) commitColumn(i, start, end int, o ragel.FlowOutput, over bool) {
	f := o.Facts()
	c := parameterResult{relate: b.views != nil}
	ordinal := i
	var meta *httpFieldMeta
	if over {
		ordinal += len(b.slots)
		meta = &b.overflow[i].meta
	} else if b.views != nil {
		meta = &b.views.fields[i]
	}
	if start == end {
		// A present empty value contributes the empty parameter, no action.
		c.ready, c.related = true, true
	} else if f.RawStart == start && f.RawEnd == end && (over || i+1 == len(b.slots)) {
		c.commit(o, b.pool.values)
	}
	if !c.ready {
		b.stats.mark(HTTPFieldDecodeLimit)
		b.pool.unavailable = true
		markUnavailable(c.public[:])
	} else if c.hasSelection {
		b.pool.selectValue(ordinal, len(b.slots), c.selected)
	}
	p := projector.Field{Kind: projector.ParameterField, Role: f.Role, Status: f.Status, Start: start, End: end, Relation: c.relation}
	copy(p.Prefix[:], c.public[:])
	if meta != nil && !c.related {
		meta.noTrack = true
	}
	if over {
		b.pool.delayed = append(b.pool.delayed, pendingColumn{id: i, field: p})
		b.overflow[i].raw = nil
		return
	}
	b.committed = append(b.committed, p)
	b.projectedSlots = append(b.projectedSlots, i)
	b.rawSlices[i] = nil
}

var cookieOperandPlan = sync.OnceValues(func() (*ragel.ListColumnPlan, error) {
	a, err := parameterActions()
	if err != nil {
		return nil, err
	}
	return plans.CookieOperand(a)
})

func (w *assignmentPool) bindList(p *ragel.ListProjection) error {
	plan, err := cookieOperandPlan()
	if err != nil {
		return err
	}
	actions, err := standaloneActions()
	if err != nil {
		return err
	}
	if w.values == nil {
		w.values = new(payloadFold)
	}
	if w.column == nil {
		w.column = new(ragel.FormJoin)
	}
	if w.operand == nil {
		w.operand = new(ragel.FormOperand)
	}
	return p.SubscribeColumn(plan, &w.list, w.column, w.operand, w.values.bind(actions, SensitivityBalanced, nil, nil))
}
func (b *httpParamBatch) commitListColumn(i, base int, item *ragel.ListEvent, over bool) {
	start := item.Equal + 1
	if item.NameMatch {
		start = item.Start
	}
	o, _ := b.pool.list.Output()
	b.commitColumn(i, base+start, base+item.End, o, over)
}

// useAssignment binds a trained parameter row to an already closed joint
// operand. Preserve the observed spelling even if a quota moves this slot.
func (w *assignmentPool) useAssignment(m *httpFieldMeta, row, width int) {
	m.assignment = row
	m.component = httpPair
	m.rawWidth = width
	m.noTrack = false
	if row <= 0 {
		m.noTrack = true
		return
	}
	o, _ := w.column.Output()
	if relation, ok := parameterRelation(o); ok {
		m.capture(relation)
	} else {
		m.noTrack = true
	}
}
