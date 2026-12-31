package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
)

// PhysicalFieldKey refers to one physical occurrence. Spelling.Present
// distinguishes a committed empty key from an absent or fragmented key.
type PhysicalFieldKey struct {
	Start, End, Parent int
	Spelling           ragel.SpellingFacts
}

func (p *fieldProjection) bindCommittedName(o ragel.FlowOutput, r *FieldResult, f *ragel.FieldFacts, id ragel.FlowIdentity) {
	key := &r.Signals.Key
	switch id.Part {
	case plans.FlowHeaderName, plans.FlowFormName, plans.FlowQueryName, plans.FlowPartName, plans.FlowJSONName:
		if !id.Discontinuous {
			*key = PhysicalFieldKey{Start: f.RawStart, End: f.RawEnd, Parent: id.Ordinal, Spelling: o.SeriesSpelling()}
		}
		p.pendingName = *key
	case plans.FlowHeaderValue, plans.FlowFormValue, plans.FlowQueryValue, plans.FlowPartHeader:
		if id.Parent == p.pendingName.Parent && id.Ordinal > id.Parent {
			*key = p.pendingName
		}
	case plans.FlowJSONString, plans.FlowJSONLiteral, plans.FlowPartData:
		if id.Part == plans.FlowJSONString {
			r.Signals.valueSpelling = o.SeriesSpelling()
		}
		*key = PhysicalFieldKey{Start: r.KeyStart, End: r.KeyEnd, Parent: id.Parent, Spelling: o.ScopedSpelling()}
	case plans.FlowCookieName, plans.FlowCookieValue:
		if id.ListKey != 0 {
			r.Signals.valueSpelling = o.SeriesSpelling()
		}
		if e := &r.Item; r.HasItem && e.NameKnown && e.Equal >= e.Start {
			end := f.RawStart - 1
			if id.Part == plans.FlowCookieName {
				end = f.RawEnd
			}
			*key = PhysicalFieldKey{Start: end - (e.Equal - e.Start), End: end, Parent: id.Parent, Spelling: ragel.SpellingFacts{Hash: e.NameSketch, Classes: e.NameClasses, Forms: e.NameForms, Present: true}}
		}
	}
}
