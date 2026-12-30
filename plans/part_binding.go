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
)

var partBindings = func() *ragel.LineBindingPlan {
	p, err := ragel.CompileLineBinding(ragel.LineBindingSpec{
		Marker: "content-disposition:", Open: "name=\"", Close: '"',
		Required: ";", Forbidden: "filename=", Trim: " \t\v\f\r",
		Keys: vecplan.AuthorityKeys(), Values: vecplan.AuthorityValues(),
		MaxNames: 16, MaxKeyBytes: 1 << 20,
		Marks: []ragel.LiteralBit{
			{Bit: 0, Text: "content-disposition: form-data;"},
			{Bit: 1, Text: "form-data;"},
		},
	})
	if err != nil {
		panic(err)
	}
	return p
}()

// PartBindings matches keys by their original spelling, including case.
// A filename, a second header or a missing blank line interrupts the pair.
func PartBindings() *ragel.LineBindingPlan { return partBindings }
