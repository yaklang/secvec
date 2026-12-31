package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/vecplan"
	"strconv"
)

// A path and its operands have different model boundaries. The operand
// columns are advanced by the same path cursor. An opaque whole path is
// retained only when its independent envelope has evidence.
type pathDelivery struct {
	fieldProjection
	owner     *httpFlowScratch
	index     int
	onOperand func(*FieldResult)
}

func (sc *httpFlowScratch) startPath() error {
	if sc.path == nil {
		sc.path = &pathDelivery{}
		sc.path.onOperand = sc.path.accept
	}
	p := sc.path
	p.index, p.owner = 0, sc
	p.fieldProjection = fieldProjection{fold: p.fold, dissect: true, keys: sc.batch.keyPlan, observePtr: p.onOperand, layoutScreen: sc.batch.regions != nil && sc.batch.regions.screen}
	if sc.batch.views != nil {
		p.valueFacts = sc.onColumn
	}
	return sc.session.session.cursor.ObservePathColumns(p)
}
func (sc *httpFlowScratch) endPath() {
	if p := sc.path; p != nil {
		p.owner = nil
		p.fieldProjection = fieldProjection{fold: p.fold}
	}
	if sc.session.Coverage().Flow.PathDropped > 0 {
		sc.batch.stats.mark(HTTPFieldLimit)
	}
}
func (p *pathDelivery) CommitField(o ragel.FlowOutput) {
	e, ok := o.PathOperand()
	if !ok {
		p.owner.batch.stats.mark(HTTPAmbiguousTarget)
		return
	}
	// This column already has a physical end. Only the role and ordinal
	// are needed; the parent projection computes the logical route span.
	if !projectPathPart(e, e.End, p.layoutScreen).Field {
		return
	}
	p.index = e.Index
	p.fieldProjection.CommitField(o)
}
func (p *pathDelivery) accept(r *FieldResult) {
	sc := p.owner
	fd := &sc.call
	f := &r.Facts
	v, ok := r.vectorPtr()
	if sc.batch.stats.rejectGap(r.State, ok) || !ok {
		return
	}
	if !sc.batch.stats.validEnvelope(f.RawStart, f.RawEnd, len(fd.rawReq)) {
		return
	}
	_, text := occurrenceText(fd.rawReq, fd.reqStr, f.RawStart, f.RawEnd)
	sc.submitOccurrence(r, v, LocPath, "path."+strconv.Itoa(p.index), text, 0)
}

func retainPathEnvelope(route *DeliveredRoute) bool {
	if !route.Complete {
		return true
	}
	f := &route.Facts
	known := f.Counts[1]
	if f.WindowLast&(1<<vecplan.PathKnownEnd) != 0 {
		known++
	}
	return f.Counts[0] > known || f.WindowByte == '~' ||
		f.WindowLast&(1<<vecplan.PathSensitiveSuffix|1<<vecplan.PathSensitiveComposite) != 0 ||
		f.WindowSeen&(1<<vecplan.PathSensitiveContains) != 0
}
