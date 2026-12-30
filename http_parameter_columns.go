package secvec

import (
	"sync"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
	"github.com/yaklang/secvec/projector"
	"github.com/yaklang/secvec/vecplan"
)

var parameterActions = sync.OnceValues(func() (*ragel.FlowActionPlan, error) {
	a, err := standaloneActions()
	if err != nil {
		return nil, err
	}
	return a.plan.WithMinimumSource()
})

type columnProgram struct {
	plain, count func() (*ragel.FlowPlan, error)
}

func columnPrograms(ordered func() *ragel.GramStridePlan) columnProgram {
	program := func(count bool) func() (*ragel.FlowPlan, error) {
		return sync.OnceValues(func() (*ragel.FlowPlan, error) {
			var keys *ragel.GramStridePlan
			if ordered != nil {
				keys = ordered()
			}
			return compileParameterColumn(keys, count)
		})
	}
	return columnProgram{plain: program(false), count: program(true)}
}

var (
	parameterPlan         = columnPrograms(nil)
	parameterScorePlan    = columnPrograms(vecplan.LexicalKeyPlan)
	parameterUnspacedPlan = columnPrograms(vecplan.UnspacedLexicalKeys)
)

func compileParameterColumn(ordered *ragel.GramStridePlan, count bool) (*ragel.FlowPlan, error) {
	actions, err := parameterActions()
	if err != nil {
		return nil, err
	}
	text := vecplan.View(ragel.PercentView)
	column := vecplan.TextBinding()
	if count {
		column = vecplan.CountBinding()
		grammar, err := vecplan.CountText()
		if err != nil {
			return nil, err
		}
		text, err = grammar.WithView(ragel.PercentView)
		if err != nil {
			return nil, err
		}
	}
	column.Part, column.Role, column.Actions = ragel.FlowContent, flowScalar, actions
	column.GramStride = ordered
	return ragel.CompileFlow(ragel.FlowSchema{Sources: []ragel.FlowSource{plans.PayloadSourceFor(text)}, Bindings: []ragel.FlowBinding{column}, MaxFields: 1})
}

// parameterColumns submits unbound operands in wire order. A committed
// field is transferred by slot, never mixed into an input batch. No
// segment prescan or terminal reclassification precedes a submission.
type parameterColumns struct {
	column    *parameterColumn
	pending   [8]int
	count     int
	nextCount int
}

func (s *parameterColumns) submit(b *httpParamBatch, dst []PVec2x) []PVec2x {
	n := len(b.rawSlices)
	if cap(dst) < n {
		dst = make([]PVec2x, n)
	} else {
		dst = dst[:n]
	}
	s.count, s.nextCount = 0, 0
	committed := 0

	for i, raw := range b.rawSlices {
		b.stats.InputFields++
		if k := b.keyPlan; k != nil && k.sources[i] == keyIndependent {
			if i < len(b.slots) {
				k.acquireIndependent(i, b.slots[i].value)
			} else {
				k.acquireIndependent(i, b.overflow[i-len(b.slots)].value)
			}
		}
		if b.views != nil && b.views.source == modelParameter && b.views.fields[i].assignment != 0 {
			m := &b.views.fields[i]
			if m.assignment < 0 {
				markUnavailable(dst[i][:])
				continue
			}
			dst[i] = b.pool.rows[m.assignment-1]
			b.stats.ProjectedFields++
			b.stats.ProjectedBytes += m.rawWidth
			b.stats.PayloadBytes += m.rawWidth
			continue
		}
		if committed < len(b.projectedSlots) && b.projectedSlots[committed] == i {
			f := &b.committed[committed]
			committed++
			width := f.End - f.Start
			b.stats.ProjectedFields++
			b.stats.ProjectedBytes += width
			b.stats.PayloadBytes += width
			if b.views != nil {
				if !b.views.fields[i].noTrack && b.views.fields[i].assignment == 0 {
					b.views.fields[i].capture(f.Relation)
				}
			}
			src := f.ModelPrefix()
			dst[i] = PVec2x{}
			if f.Kind == projector.ParameterField && unavailablePayload(src[:]) {
				markUnavailable(dst[i][:])
			} else {
				copy(dst[i][:], src[:])
			}
			continue
		}
		b.stats.PayloadBytes += len(raw)
		if len(raw) == 0 {
			dst[i] = PVec2x{}
			continue
		}
		if len(raw) > singleSegmentFastThreshold {
			s.flush(b, dst)
			b.stats.ScalarFields++
			s.submitOne(b, dst, i)
			continue
		}
		s.pending[s.count] = i
		s.count++
		if s.count == len(s.pending) {
			s.flush(b, dst)
		}
	}
	s.flush(b, dst)
	return dst
}

func (s *parameterColumns) flush(b *httpParamBatch, dst []PVec2x) {
	if s.count == 0 {
		return
	}
	b.stats.PayloadBatches++
	b.stats.BatchedFields += s.count
	for _, i := range s.pending[:s.count] {
		s.submitOne(b, dst, i)
	}
	s.count = 0
}

func (s *parameterColumns) submitOne(b *httpParamBatch, dst []PVec2x, i int) {
	if s.column == nil {
		s.column = new(parameterColumn)
	}
	c := s.column
	c.ready, c.hasSelection, c.relate = false, false, b.views != nil
	c.keys = nil
	if k := b.keyPlan; k != nil && i < len(k.sources) {
		switch k.sources[i] {
		case keyOnOperand, keyUnspaced:
			c.keys, c.index, c.keyWidth = k, i, len(b.rawSlices[i])
		case keyOnPrefix:
			c.keys, c.index, c.keyWidth = k, i, len(b.slots[i].value)
		}
	}
	c.count = s.nextCount < len(b.countSlots) && b.countSlots[s.nextCount] == i
	if c.count {
		s.nextCount++
	}
	err := c.read(b.rawSlices[i])
	c.keys = nil
	if err != nil || !c.ready {
		b.stats.mark(HTTPFieldDecodeLimit)
		b.pool.unavailable = true
		markUnavailable(dst[i][:])
		if b.views != nil {
			b.views.fields[i].noTrack = true
		}
		return
	}
	if c.count {
		if !c.countKnown {
			b.pool.unavailable = true
			b.stats.mark(HTTPFieldDecodeLimit)
		} else {
			b.signals |= httpKeySignals(c.countSignal)
		}
	}
	dst[i] = c.public
	if b.views != nil && b.views.fields[i].assignment == 0 {
		if c.related {
			b.views.fields[i].capture(c.relation)
		} else {
			b.views.fields[i].noTrack = true
		}
	}
	if c.hasSelection {
		b.pool.selectValue(i, len(b.slots), c.selected)
	}
}

type parameterColumn struct {
	count, countKnown bool
	countSignal       vecplan.AssignmentSignals
	keyWidth          int
	keys              *parameterKeys
	index             int
	fold              payloadFold
	cursor            ragel.FlowCursor
	parameterResult
}
type parameterResult struct {
	public, selected                     PVec2x
	relation                             ragel.ViewRelation
	ready, hasSelection, relate, related bool
}

func (c *parameterColumn) read(raw []byte) error {
	acquire := parameterPlan
	if c.keys != nil {
		acquire = parameterScorePlan
		if c.keys.sources[c.index] == keyUnspaced {
			acquire = parameterUnspacedPlan
		}
	}
	compile := acquire.plain
	if c.count {
		c.countKnown = false
		compile = acquire.count
	}
	plan, err := compile()
	if err != nil {
		return err
	}
	if err = c.cursor.Reset(plan, plans.FlowPayload, 0, c); err != nil {
		return err
	}
	if c.keys != nil && c.keyWidth != len(raw) {
		if err = c.cursor.ExpectOrderedPrefix(len(raw), c.keyWidth); err != nil {
			return err
		}
	} else if c.keys != nil || len(raw) > vecplan.DocumentViewLimit {
		if err = c.cursor.ExpectSingleField(len(raw)); err != nil {
			return err
		}
	}
	n, err := c.cursor.Feed(raw, true)
	if err != nil {
		return err
	}
	if n != len(raw) || !c.cursor.Done() {
		return ErrProjectionUnavailable
	}
	return nil
}

// The parameter and transaction contracts differ only for a reduced document.
// The original distribution belongs to the public parameter. The transaction
// consumes the selected distribution. At the minimum width the two policies
// may select different spellings, both already committed by the cursor.
func (c *parameterColumn) ColumnFold() ragel.ActionFold {
	plan, _ := standaloneActions()
	return c.fold.bind(plan, SensitivityBalanced, nil, nil)
}
func (c *parameterColumn) CommitField(o ragel.FlowOutput) {
	c.parameterResult.commit(o, &c.fold)
	if c.count {
		forms, ok := o.Forms(ragel.RawView)
		c.countSignal, c.countKnown = vecplan.CountSignal(forms), ok
	}
	if c.keys != nil && !c.keys.commit(c.index, o) {
		c.ready = false
	}
}
func (c *parameterResult) commit(o ragel.FlowOutput, fold *payloadFold) {
	_, ok := o.Actions()
	if !ok || o.Identity().Part != ragel.FlowContent {
		return
	}
	if fold == nil {
		return
	}
	spelling := o.ActionSpelling()
	if c.relate {
		c.relation, c.related = parameterRelation(o)
	}
	row := fold.main
	if !row.Complete() {
		return
	}
	c.public = PVec2x(row.Vector)
	if spelling.SourceMeasured {
		c.hasSelection = true
		c.selected = c.public
		if _, ok := o.MinimumSource(); ok {
			original := fold.alt
			if !original.Complete() {
				return
			}
			c.selected = PVec2x(original.Vector)
		}
		c.public[DimPayloadLenLog], c.public[DimShannonEntropy] = projector.SourceDistribution(ragel.RunResult{Width: spelling.SourceWidth, Entropy: spelling.SourceEntropy})
	}
	c.ready = true
}

func (w *assignmentPool) selectValue(i, main int, row PVec2x) {
	index := &w.direct
	if i >= main {
		index = &w.overflow
		i -= main
	}
	// A declared key-value spelling has priority over the individual value.
	if i < len(*index) && (*index)[i] != 0 {
		return
	}
	w.rows = append(w.rows, row)
	*index = recordAssignment(*index, i, len(w.rows))
}

// A short physical scalar contributes a relation only when it belongs
// to the batch grammar. A marked document is a distinct policy even if
// the partitioner eventually produces a single interval.
func parameterRelation(o ragel.FlowOutput) (ragel.ViewRelation, bool) {
	spelling := o.ActionSpelling()
	if spelling.Reduced || spelling.Width > singleSegmentFastThreshold || o.Facts().Raw.Surface.Marked {
		return ragel.ViewRelation{}, false
	}
	a, ok := o.Actions()
	if !ok {
		return ragel.ViewRelation{}, false
	}
	return a.Relation()
}
