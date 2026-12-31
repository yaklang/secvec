package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
)

// responseColumn is a source entry, never a projection on an existing field.
// Keys, line shape and response actions are produced by one compiled cursor.
var responseColumn = plans.CompileResponseText(plans.JSONValues())

type responseColumnFacts struct {
	sample      ragel.ResponseFacts
	keys        [plans.ResponseKeyBudget]ragel.ResponseKey
	firstMarkup int
	slots       [4]int
	insert      bool
}

// captureResponseColumn is for independent body observations. Projecting a
// response already embedded in an exchange consumes its saved facts instead.
func captureResponseColumn(src []byte, declared ragel.Class, sc *ragel.Scratch) (o responseColumnFacts, err error) {
	program := getRulesEngine().http()
	o.sample, err = responseColumn.Scan(src, declared, o.keys[:], program.respProg, sc)
	if err != nil {
		return responseColumnFacts{}, err
	}
	o.firstMarkup = int(sc.Reg(program.firstHTML))
	o.insert = sc.HasFlag(program.insertInto)
	for j, slot := range program.respSlots {
		o.slots[j] = int(sc.Slot(slot))
	}
	return o, nil
}

// describe is a pure reduction. A sampled prefix never certifies the rest of
// the original response or supplies evidence for a different message.
func (o *responseColumnFacts) describe(media plans.EntityView, sketch *httpTokenSketch) httpResponseBodyFacts {
	f := &o.sample
	if f.TrimStart == f.TrimEnd {
		return httpResponseBodyFacts{}
	}
	facts := httpResponseBodyFacts{present: true, lines: f.Lines, commaLines: f.CommaLines, colonLines: f.ColonLines, hits: o.slots, dump: o.insert || media.Active(plans.EntityDump)}
	classes := f.Classes | media.Selected.ResponseClasses()
	facts.html = classes&plans.ResponseHTMLClass != 0 || o.firstMarkup > 0 && o.firstMarkup <= min(f.TrimEnd, f.TrimStart+plans.ResponseHeadBytes)
	facts.json = !facts.html && classes&plans.ResponseJSONClass != 0
	if sketch != nil {
		switch {
		case facts.html:
			sketch.addStr("RT:html")
		case facts.json:
			sketch.addStr("RT:json")
			for _, key := range o.keys[:f.Keys] {
				sketch.recordHash(key.Hash)
			}
		}
	}
	return facts
}

// ResponseObservation owns a projection input, with source extent separate
// from the sampled prefix. A truncated prefix can still have positive
// witnesses. It cannot certify the rest of the body.
type ResponseObservation struct {
	Start, End, Bytes, Observed        int
	Sampled, Incomplete, Discontinuous bool
	Status                             ragel.GrammarStatus
	column                             responseColumnFacts
}

func (s *FieldSession) ResponseObservation() (o ResponseObservation) {
	c := &s.session.cursor
	o.Status = c.Status()
	o.Incomplete = !c.Done() || o.Status&(ragel.Partial|ragel.Overflow|ragel.Truncated) != 0
	col, ok := c.EnvelopeColumn()
	if !ok {
		return
	}
	o.Start, o.End, o.Bytes, o.Observed = col.Start, col.End, col.Bytes, col.Sampled
	o.Sampled = col.Sampled < col.Bytes
	o.Discontinuous = col.End-col.Start != col.Bytes
	o.Status |= col.Status
	o.Incomplete = o.Incomplete || col.Status&^ragel.Truncated != 0 || col.Bytes != 0 && !col.Actions.Available(ragel.TrackRaw)
	v := &o.column
	v.sample = col.Layout
	for i := 0; i < col.Layout.Keys; i++ {
		v.keys[i], _ = col.Key(i)
	}
	ids := getRulesEngine().http()
	v.firstMarkup = int(col.Actions.Register(ragel.TrackRaw, ids.firstHTML))
	v.insert = col.Actions.Flag(ragel.TrackRaw, ids.insertInto)
	for i, k := range ids.respSlots {
		v.slots[i] = int(col.Actions.Slot(ragel.TrackRaw, k))
	}
	return
}

func (p *httpProtocolFacts) commitResponse(o *ResponseObservation, sketch *httpTokenSketch) {
	p.response.length = o.Bytes
	p.response.body = o.column.describe(plans.EntityView{}, sketch)
	p.response.body.dump = p.response.body.dump || p.response.export
}
