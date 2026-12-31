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
