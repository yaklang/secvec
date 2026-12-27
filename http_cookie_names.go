package secvec

import "github.com/yaklang/minirehs/ragel"

// The low byte of NameForms remains the role vocabulary. The next byte
// is confined to the raw name. A bad or unknown spelling must not inherit
// a verdict from the value or an adjacent name.
type cookieNameFacts uint8

const (
	cookieNameBound cookieNameFacts = 1 << iota
	cookieNameKey
	cookieNameTransfer
	cookieNameEnvelope
)

var cookieNameBindings = func() *ragel.TextPlan {
	d, err := compileBoundedWireForms(512,
		"(?s:.+)", "(?si:.*(?:"+prototypePattern+"|\\[|\\]).*)",
		"(?s:(?:"+cookieSerialPattern+"|"+cookieOtherPattern+").*)", "(?s:eyJ.*)",
	).WithOutputs(uint64(cookieNameBound)<<8, uint64(cookieNameKey)<<8, uint64(cookieNameTransfer)<<8, uint64(cookieNameEnvelope)<<8)
	if err != nil {
		panic(err)
	}
	both, err := ragel.JoinASCIIClassifiers(nameForms, d, 1024)
	if err != nil {
		panic(err)
	}
	plan, err := bindingKeys.WithForms(both)
	if err != nil {
		panic(err)
	}
	return plan
}()

// A name is committed at the assignment delimiter. Short names do not
// qualify for the key check even when the pair itself is long enough.
func cookieKeyFacts(e *ragel.CookieEvent) cookieNameFacts {
	if !e.NameKnown {
		return 0
	}
	x := cookieNameFacts(e.NameForms >> 8)
	if e.Equal-e.Start < 5 {
		x &^= cookieNameKey
	}
	return x
}
