//go:build minirehs_regions

package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fielddecision"
)

// The scanner alone establishes identity. These entries retain neither
// raw keys nor scratch lanes. A private syntax plan has no shared source.
// Each assignment keeps its own role, decoded offsets, context and rank.
type sharedProjection struct {
	source   ragel.RegionSource
	prefix   PVec2x
	spectrum pendingSpectrum
}

type projectionTable struct {
	slots    [httpScanLanes]sharedProjection
	reused   int
	slotMask uint16
	active   bool
}

func (p *projectionTable) end() {
	clear(p.slots[:])
	p.active = false
}

func canShareProjection(m *httpFieldMeta, loc ParamLocation, valueWidth, limit int, v ragel.ViewProfile) bool {
	return v.Width >= 8 && v.Width <= 64 && v.Width <= limit && valueWidth == v.Width && !maskHas(&v.Mask, '+') &&
		m.semanticValue() && !m.quotedRecord && m.argument == 0 && !m.filename &&
		(loc == LocQuery || loc == LocBody && (m.container == httpJSON || m.container == httpForm))
}

func (p *projectionTable) selectSource(o ragel.RegionOutput, m *httpFieldMeta, loc ParamLocation, n, limit int) (*sharedProjection, bool) {
	if p == nil || !p.active {
		return nil, false
	}
	source := o.Source()
	slot := source.Slot()
	if slot == 0 {
		return nil, false
	}
	v, ok := o.Profile(ragel.TrackRaw)
	if !ok || !canShareProjection(m, loc, n, limit, v) {
		return nil, false
	}
	e := &p.slots[slot-1]
	if e.source != source {
		e.source = source
		return e, false
	}
	p.reused++
	p.slotMask |= 1 << uint(slot-1)
	return e, true
}

type fieldProjectionDemand struct {
	step                         fielddecision.FieldStep
	shape                        uint8
	fit                          float32
	shared                       *sharedProjection
	header                       *headerProbe
	memo                         int
	hit                          bool
	selected, started, projected bool
	choice                       projectionChoice
}

// receiveField is the ordered, fact-only entry for every non-cached
// field. An unresolved projection still needs the live lane. No consumer
// can ask the scanner to start the input again.
func (w *HTTPRegionWorkspace) receiveField(out ragel.RegionOutput) ragel.RegionDemand {
	i := out.Index()
	m := &w.views.fields[i]
	w.resetPostC99Cache(i)
	w.batchStart = i + 1
	if out.Role() != 0 {
		if w.resolveCookie(out) == ragel.RegionResolved {
			return ragel.RegionResolved
		}
		if r := &w.cookieOutput; r.ready {
			r.ready = false
			if r.index == i && r.role == cookieOutputRole(m) {
				w.postCache.effects = r.effects
				w.postCache.cookie = r.step
				w.fieldViews(m).records = &r.records
			}
		}
	}
	if m.copies != 0 {
		w.beginRun(i, m)
	}
	d := fieldProjectionDemand{memo: -1, header: w.headers.consume(i)}
	if reuseNeutralValues {
		d.memo, _ = w.neutral.consume(i)
	}
	if reuseHTTPValues && w.sharedPrefixes != nil {
		f := &w.frame.batch.slots[i]
		d.shared, d.hit = w.sharedPrefixes.selectSource(out, m, f.loc, len(f.value), w.decodeLimit())
	}
	w.receipt.bind(out, w.execution != nil)
	if w.structure != nil || w.semantic != nil {
		w.bindSyntax(out)
	}
	w.registerField(i)
	// A Cookie grammar already binds the name. Other parameter
	// grammars publish the key role once before choosing consumers.
	if w.context.screen && m.nameBinding == 0 && !m.identifier && m.component == httpValueOnly {
		f := &w.frame.batch.slots[i]
		if f.loc == LocBody || f.loc == LocQuery || f.loc == LocCookie {
			m.binding(f.name)
		}
	}
	if w.sparseActive && d.shared == nil && d.memo < 0 && i >= w.rankUntil {
		d.step = w.admitRegion(out)
		if d.step.Stage == fielddecision.FieldSettled {
			w.skipZeroSignalIdentifier(i, out.Width())
			return ragel.RegionResolved
		}
		if d.step.Stage == fielddecision.FieldInspect && m.copies == 0 {
			loc := w.frame.batch.slots[i].loc
			ok := m.headerRef != 0 && w.admitReference(out, &d) ||
				(loc == LocQuery || loc == LocBody) && w.admitWord(out, &d)
			if ok && d.header == nil && w.structure == nil && w.semantic == nil && !w.needsSparseProjection(i) {
				w.commitSparseOutput(out, d.shape, d.fit)
				return ragel.RegionResolved
			}
		}
	}
	e := w.engine
	plan := rankPlan{&e.flags, &e.slots, &e.regs, &e.ids, &e.primitiveFlags, e.prog.NumChains()}
	if w.rankObserved(out, &d, plan, &w.embed.operators) {
		return ragel.RegionResolved
	}
	w.demand = d
	return ragel.RegionPending
}
