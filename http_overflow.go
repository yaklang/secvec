package secvec

import "github.com/yaklang/minirehs/ragel"

const (
	occurrenceLimit = 48
	memberLimit     = 24
	overflowRows    = 64
	overflowBytes   = 8192
	keptRows        = 3
)

type overflowTicket struct {
	ordinal int
	score   float32
}
type overflowBudget struct {
	regular, fields, bytes, first int
	partial                       bool
	top                           [keptRows]overflowTicket
}

var reserveDelimiters = ragel.BuildByteSetMask("<>'\"\x60${}();|/\\%")

// A bounded dissection report consumes completed facts independently
// of detector selection. Eligibility never authorizes an action omission.
func (b *httpParamBatch) retainOccurrence(r *FieldResult, loc ParamLocation, container uint8, width int, v *PVec2x) (admitted, over bool) {
	q := &b.budget[locationIndex(loc)]
	limit := occurrenceLimit
	if loc == LocCookie || container == httpJSON {
		limit = memberLimit
	}
	if q.regular < limit && q.first == 0 {
		q.regular++
	} else {
		if loc == LocCookie && width != 0 && r.HasItem && !r.Item.NameMatch && r.Item.ExtraKnown && r.Item.ExtraForms == 1 {
			b.stats.FilteredCookies++
			return false, false
		}
		over = true
		b.stats.OverflowFields++
		if q.fields >= overflowRows || width > overflowBytes-q.bytes ||
			(q.fields >= 40 || width > 4096-q.bytes) && !r.Signals.reservedSpelling && !httpValueIntersects(r.Facts.Raw.Mask, reserveDelimiters) {
			q.partial = true
			b.stats.OmittedFields++
			return false, false
		}
		ticket := overflowTicket{ordinal: len(b.slots) + 1, score: httpRegionScore(v, maxParamSlotAttack(v))}
		if q.first == 0 {
			q.first = ticket.ordinal
		}
		q.fields++
		q.partial = q.partial || q.fields > keptRows
		q.bytes += width
		for i := range q.top {
			// A displaced winner can tie a later one. Preserve its
			// original ordinal even when it no longer heads the list.
			if q.top[i].ordinal == 0 || ticket.score > q.top[i].score ||
				ticket.score == q.top[i].score && ticket.ordinal < q.top[i].ordinal {
				q.top[i], ticket = ticket, q.top[i]
				if ticket.ordinal == 0 {
					break
				}
			}
		}
	}
	b.stats.ProjectedFields++
	b.stats.ProjectedBytes += width
	b.stats.PayloadBytes += width
	return true, over
}

func (q *overflowBudget) retained(ordinal int) bool {
	if q.first == 0 || ordinal < q.first || q.fields <= keptRows {
		return true
	}
	for _, row := range q.top {
		if row.ordinal == ordinal {
			return true
		}
	}
	return false
}

// Compact in wire order. Move identities and ordered lexical rows with
// their source vector. No input or mutable grammar survives for ranking.
func (b *httpParamBatch) finishOccurrences(d *messageDelivery) {
	n := 0
	b.stats.InputFields = len(d.params)
	for i := range d.params {
		slot := &d.params[i]
		if !b.budget[locationIndex(slot.Location)].retained(i + 1) {
			continue
		}
		d.exchange.pool.accept(&slot.Vec2x)
		if n != i {
			d.params[n], b.slots[n] = *slot, b.slots[i]
			if w := b.views; w != nil {
				w.fields[n] = w.fields[i]
			}
			if k := b.keyPlan; k != nil {
				k.columns.rows[n] = k.columns.rows[i]
				k.sources[n] = k.sources[i]
			}
		}
		n++
	}
	if n == len(d.params) {
		return
	}
	b.stats.SummarizedFields = len(d.params) - n
	clear(d.params[n:])
	d.params = d.params[:n]
	clear(b.slots[n:])
	b.slots = b.slots[:n]
	if w := b.views; w != nil {
		clear(w.fields[n:])
		w.fields = w.fields[:n]
	}
	if k := b.keyPlan; k != nil {
		k.trim(n)
	}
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

// Select by independent evidence. Break ties in wire order and never
// transfer evidence from a discarded field to a retained one.
func httpRegionScore(v *PVec2x, risk float32) float32 {
	score := max(risk, v[Dim2xShortProbeRisk], v[Dim2xMultiPrimConfirm], v[DimEvasionUnicodeSplit], v[DimReconScannerSignal])
	return score + 0.1*max(v[DimQuoteImbalance], v[DimWeirdWhitespace], v[DimNestedEncodeDepth])
}

func httpValueIntersects(m [4]uint64, b [4]uint64) bool {
	return m[0]&b[0]|m[1]&b[1]|m[2]&b[2]|m[3]&b[3] != 0
}
