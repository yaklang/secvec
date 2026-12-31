package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
)

// The differential tests compare two subscribers of the same document
// language. The extraction below records events and never recognizes a token.
type documentFactCheck struct {
	ragel.JSONCursor
	field jsonFieldReducer
}

func (c *documentFactCheck) open(raw []byte, parent uint64) {
	c.field = jsonFieldReducer{}
	trimmed := trimScalar(raw)
	observe := len(trimmed) >= 7 && len(trimmed) <= 512 && trimmed[0] == '{'
	if observe {
		c.field = jsonFieldProjection(raw, trimmed, true, true, true)
	}
	plans.JSONRecords(plans.JSONSingle, false, observe).ReadInto(raw, parent, &c.JSONCursor)
}
func (c *documentFactCheck) next(e *ragel.JSONEvent) bool {
	if !c.JSONCursor.Next(e) {
		return false
	}
	if c.field.to != 0 {
		c.field.observe(&c.JSONCursor, *e)
	}
	return true
}
func (c *documentFactCheck) observation() jsonFieldObservation {
	return c.field.finish(c.CloseMismatch())
}
func observedDifference(raw []byte, obs jsonFieldObservation) scalarProof {
	return jsonFieldDifferential(raw, nil, &obs, nil)
}
func conflictingRootValues(raw []byte) bool {
	var m jsonTypedMembers
	c := plans.JSONRecords(plans.JSONSingle, true, false).Read(raw, 0)
	var e ragel.JSONEvent
	for c.Next(&e) {
		m.observe(&c, e, raw)
	}
	return m.conflict
}

// Only tests needing to inspect the original slice extract the committed
// offsets here. Production consumers must use the structured field facts.
func collectDocumentEvents(raw []byte, batch *httpParamBatch, format plans.JSONFormat, limit int, audit ...*[][]byte) (int, int) {
	p := plans.JSONRecords(format, batch.regions.jsonBoundariesOnly, false)
	cur := p.Read(raw, 0)
	var e ragel.JSONEvent
	first := len(batch.slots)
	peak := 0
	for cur.Next(&e) {
		if e.RecordBreak {
			batch.stats.JSONRecordBreaks++
		}
		if e.Kind == ragel.JSONOpen {
			peak = max(peak, e.Depth+1)
		}
		if len(batch.slots)-first >= limit {
			continue
		}
		name := string(raw[e.Name.Start:e.Name.End])
		from, to := e.Start, e.End
		switch e.Kind {
		case ragel.JSONStringValue:
			text := cur.Text()
			from, to = text.Start, text.End
		case ragel.JSONScalarValue:
		case ragel.JSONText:
			name = "_text"
		case ragel.JSONFragment:
			name = "_json_fragment"
		default:
			continue
		}
		batch.current = httpFieldMeta{broken: e.Kind == ragel.JSONFragment}
		batch.addBytes(LocBody, name, string(raw[from:to]), raw[from:to])
		if len(audit) > 0 {
			*audit[0] = append(*audit[0], raw[from:to])
		}
	}
	summary := cur.Summary()
	if !summary.Complete {
		batch.stats.mark(HTTPJSONFraming)
	}
	if summary.Broken && batch.views != nil {
		for i := first; i < len(batch.views.fields); i++ {
			batch.views.fields[i].broken = true
		}
	}
	return len(batch.slots) - first, peak
}

// Independent segment-level reference for the structural observation. The
// quote plan reports original spelling and nesting, while the record reader
// contributes the first committed field and the physical key width.
func observeRecordTerms(raw []byte, p *httpParamBatch) memberObservation {
	var o memberObservation
	if len(p.slots) == 0 {
		return o
	}
	c := quotedRecordPlan.QuotesPrefix(raw, 8192)
	var counts ragel.QuoteCounts
	for {
		if _, ok := c.Next(&counts); !ok {
			break
		}
	}
	switch {
	case len(p.slots[0].name) >= 1024:
		o.proof = scalarProof{ClassJSONParser, "oversized_key"}
	case c.Peak >= 45:
		o.proof = scalarProof{ClassJSONParser, "deep_nesting"}
	case c.Bad < 0 && schemaTermsMatch(&counts, c.Peak):
		o.proof = scalarProof{ClassJSONParser, "schema_bomb"}
	}
	return o
}
