package cookieplan

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
)

// The low byte of NameForms remains the role vocabulary. The next byte
// is confined to the raw name. A bad or unknown spelling must not inherit
// a verdict from the value or an adjacent name.
type NameFacts uint8

const (
	NameBound NameFacts = 1 << iota
	NameKey
	NameTransfer
	NameEnvelope
)

var cookieNameBindings = func() *ragel.TextPlan {
	d, err := fieldplan.CompileBoundedWireForms(512,
		"(?s:.+)", "(?si:.*(?:"+fieldplan.PrototypePattern()+"|\\[|\\]).*)",
		"(?s:(?:"+SerialPattern+"|"+OtherPattern+").*)", "(?s:eyJ.*)",
	).WithOutputs(uint64(NameBound)<<8, uint64(NameKey)<<8, uint64(NameTransfer)<<8, uint64(NameEnvelope)<<8)
	if err != nil {
		panic(err)
	}
	both, err := ragel.JoinASCIIClassifiers(fieldplan.NameForms(), d, 1024)
	if err != nil {
		panic(err)
	}
	plan, err := fieldplan.BindingKeys().WithForms(both)
	if err != nil {
		panic(err)
	}
	return plan
}()

// A name is committed at the assignment delimiter. Short names do not
// qualify for the key check even when the pair itself is long enough.
func KeyFacts(e *ragel.CookieEvent) NameFacts {
	if !e.NameKnown {
		return 0
	}
	x := NameFacts(e.NameForms >> 8)
	if e.Equal-e.Start < 5 {
		x &^= NameKey
	}
	return x
}
