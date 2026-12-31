package secvec

import "github.com/yaklang/minirehs/ragel"

// Both admission paths retain an absolute physical witness. A declaration
// controls where to start. Neither a length mismatch nor a generic suffix
// is evidence of another request.
func (p *httpProtocolFacts) recordAfter(id ragel.FlowIdentity, start, width int, lead ragel.LeadingFacts) {
	if lead.Status&ragel.Overflow != 0 {
		p.limited = true
		return
	}
	if lead.Classes == 0 || lead.Status != 0 || lead.Start < 0 || lead.End <= lead.Start || lead.End > width {
		return
	}
	p.smuggling |= HTTPSmuggleEmbeddedRequest
	p.framingConflict = true

	p.following = FieldWitness{Identity: id, View: ragel.RawView, RawStart: start + lead.Start, RawEnd: start + lead.End}
}
