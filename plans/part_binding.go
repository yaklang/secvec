package plans

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/vecplan"
)

// A complete envelope and a free text excerpt have different admission
// conditions. Both projections use the same physical line subscription.
const (
	PartFormDisposition uint64 = 1 << iota
	PartFormData
	PartFence
)

var (
	partBindings       = compilePartBindings(false)
	recordPartBindings = compilePartBindings(true)
)

func compilePartBindings(record bool) *ragel.LineBindingPlan {
	s := ragel.LineBindingSpec{
		Marker: "content-disposition:", Open: "name=\"", Close: '"',
		Required: ";", Forbidden: "filename=", Trim: " \t\v\f\r",
		Keys: vecplan.AuthorityKeys(), Values: vecplan.AuthorityValues(),
		MaxNames: 16, MaxKeyBytes: 1 << 20,
		Marks: []ragel.LiteralBit{
			{Bit: 0, Text: "content-disposition: form-data;"},
			{Bit: 1, Text: "form-data;"},
		},
	}
	if record {
		s.Marks = append(s.Marks, ragel.LiteralBit{Bit: 2, Text: "\x60\x60\x60"}, ragel.LiteralBit{Bit: 2, Text: "~~~"})
	}
	p, err := ragel.CompileLineBinding(s)
	if err != nil {
		panic(err)
	}
	return p
}

// PartBindings matches keys by their original spelling, including case.
// A filename, a second header or a missing blank line interrupts the pair.
func PartBindings() *ragel.LineBindingPlan { return partBindings }

// RecordPartBindings includes document fences in the same body traversal.
func RecordPartBindings() *ragel.LineBindingPlan { return recordPartBindings }
