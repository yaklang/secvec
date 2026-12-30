package secvec

import "unsafe"

// Per location, limit both the input to the payload engine and the number
// of retained results. Keep spare capacity for later structured fields.
// No separator can make arbitrary HTTP field concatenation unambiguous.
const (
	httpOverflowFields = 64
	httpOverflowBytes  = 8192
	httpOverflowKeep   = 3
)

type overflowBudget struct {
	fields, bytes int
	partial       bool
}

type overflowField struct {
	loc         ParamLocation
	name, value string
	raw         []byte
	meta        httpFieldMeta
	hints       httpKeySignals
}

func locationIndex(loc ParamLocation) int {
	switch loc {
	case LocPath:
		return 0
	case LocQuery:
		return 1
	case LocBody:
		return 2
	case LocHeader:
		return 3
	case LocCookie:
		return 4
	}
	panic("secvec: unknown HTTP parameter location")
}

func (b *httpParamBatch) reserveOverflow(loc ParamLocation, size int, raw []byte) bool {
	q := &b.budget[locationIndex(loc)]
	size = max(len(raw), size)
	keep := q.fields < 40 && size <= 4096-q.bytes
	if !keep && q.fields < httpOverflowFields && size <= httpOverflowBytes-q.bytes {
		keep = hasSuspiciousOverflowBytes(raw)
	}
	return b.reserveCandidate(loc, size, keep)
}

func (b *httpParamBatch) reserveCandidate(loc ParamLocation, size int, keep bool) bool {
	b.stats.OverflowFields++
	q := &b.budget[locationIndex(loc)]
	if q.fields >= httpOverflowFields || size > httpOverflowBytes-q.bytes ||
		((q.fields >= 40 || size > 4096-q.bytes) && !keep) {
		q.partial = true
		b.stats.OmittedFields++
		return false
	}
	q.fields++
	q.partial = q.partial || q.fields > httpOverflowKeep
	q.bytes += size
	return true
}

func (b *httpParamBatch) addOverflow(loc ParamLocation, name, value string, raw []byte) {
	meta := b.current
	if b.views != nil {
		b.admitName(&meta, loc, name)
	}
	meta.overflow = true
	meta.rawWidth = len(raw)
	meta.valueWidth = len(value)
	meta.sameRawValue = len(value) > 0 && len(value) == len(raw) && unsafe.StringData(value) == unsafe.SliceData(raw)
	meta.prePairEq = meta.component == httpPair && len(raw) == len(name)+1+len(value) && len(name) > 0 && len(value) > 0 && raw[len(name)] == '='
	b.overflow = append(b.overflow, overflowField{loc, name, value, raw, meta, 0})
	if k := b.keyPlan; k != nil {
		k.delay(meta.sameRawValue)
	}
}

func (b *httpParamBatch) prepareOverflow() {
	for k := range b.pool.delayed {
		x := &b.pool.delayed[k]
		b.projectedSlots = append(b.projectedSlots, len(b.slots)+x.id)
		b.committed = append(b.committed, x.field)
	}
	if k := b.keyPlan; k != nil {
		k.expand()
	}
	for i := range b.overflow {
		f := &b.overflow[i]
		b.rawSlices = append(b.rawSlices, f.raw)
		if b.views != nil {
			b.views.fields = append(b.views.fields, f.meta)
		}
	}
}

// Select by independent evidence. Break ties in wire order and never
// transfer evidence from a discarded field to a retained one.
func httpRegionScore(v *PVec2x, risk float32) float32 {
	score := max(risk, v[Dim2xShortProbeRisk], v[Dim2xMultiPrimConfirm], v[DimEvasionUnicodeSplit], v[DimReconScannerSignal])
	return score + 0.1*max(v[DimQuoteImbalance], v[DimWeirdWhitespace], v[DimNestedEncodeDepth])
}

func (b *httpParamBatch) finishOverflow(vecs []PVec2x) {
	n := len(b.slots)
	type candidate struct {
		index int
		score float32
	}
	var top [5][httpOverflowKeep]candidate
	for i := range b.overflow {
		v := b.pool.get(b.pool.overflow, i, &vecs[n+i])
		score := httpRegionScore(v, maxParamSlotAttack(v))
		r := candidate{i + 1, score}
		row := &top[locationIndex(b.overflow[i].loc)]
		for j := range row {
			if row[j].index == 0 || r.score > row[j].score {
				row[j], r = r, row[j]
			}
			if r.index == 0 {
				break
			}
		}
	}
	for i := range b.overflow {
		f := &b.overflow[i]
		for _, c := range top[locationIndex(f.loc)] {
			if c.index != i+1 {
				continue
			}
			if b.views != nil {
				b.views.fields[len(b.slots)] = b.views.fields[n+i]
			}
			// Wire order guarantees the destination is never ahead of the source.
			b.signals |= f.hints
			b.pool.promote(i, len(b.slots))
			if k := b.keyPlan; k != nil {
				k.promote(n+i, len(b.slots))
			}
			vecs[len(b.slots)] = vecs[n+i]
			b.slots = append(b.slots, httpParamRef{f.loc, f.name, f.value})
			break
		}
	}
	if k := b.keyPlan; k != nil {
		k.trim(len(b.slots))
	}
	b.stats.SummarizedFields = len(b.overflow) - (len(b.slots) - n)
	if b.views != nil {
		b.views.fields = b.views.fields[:len(b.slots)]
	}
	clear(b.overflow)
	b.overflow = b.overflow[:0]
}
