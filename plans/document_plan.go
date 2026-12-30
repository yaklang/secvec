//go:build minirehs_regions

package plans

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/vecplan"
)

// DocumentShapes recognizes embedded message envelopes, distinct from
// framing the transport. A second message has a different set of leads.
// Offset 9 and the literal sets are part of the existing snippet model.
func DocumentShapes() *ragel.LineShapePlan { return documentShapes }

var documentShapes = func() *ragel.LineShapePlan {
	q := ragel.LineShapeSpec{
		Limit: 16384, SampleAt: 9,
		Lead: []ragel.LiteralBit{
			{Bit: vecplan.ResponseLead, Text: "http/1."},
			{Bit: vecplan.ResponseLead, Text: "http/2"},
			{Bit: vecplan.NumberedResponseLead, Text: "http/1."},
			{Bit: vecplan.NestedMessageLead, Text: "http/1."},
			{Bit: vecplan.NestedMessageLead, Text: "delete /"},
		},
		Contains: []ragel.LiteralBit{
			{Bit: vecplan.SequenceVersion, Text: " http/1"},
			{Bit: vecplan.SequenceVersion, Text: " http/2"},
		},
		Labels: []ragel.LiteralBit{
			{Bit: vecplan.CountLabel, Text: "content-length:"},
			{Bit: vecplan.TransferLabel, Text: "transfer-encoding:"},
			{Bit: vecplan.AddressLabel, Text: "host:"},
			{Bit: vecplan.FormatLabel, Text: "content-type:"},
		},
		Values: []ragel.LineValuePrefix{
			{Label: vecplan.FormatLabel, Prefix: "text/html", Bit: vecplan.MarkupValue},
		},
		Groups: vecplan.DocumentGroups(),
	}
	for _, lead := range []string{"get /", "post /", "put /", "head /"} {
		q.Lead = append(q.Lead,
			ragel.LiteralBit{Bit: vecplan.SequenceLead, Text: lead},
			ragel.LiteralBit{Bit: vecplan.NestedMessageLead, Text: lead})
	}
	p, err := ragel.CompileLineShapes(q)
	if err != nil {
		panic(err)
	}
	return p
}()
