package secvec

import (
	"github.com/yaklang/minirehs/ragel"
)

// Keep the physical span with the spelling. A nested object can
// temporarily hide an array label, including a label on an outer array.
type jsonKeyReceipt struct {
	span  ragel.JSONSpan
	facts httpKeyFacts
	forms uint64
}

func (r jsonKeyReceipt) at(s ragel.JSONSpan) jsonKeyReceipt {
	if r.span == s {
		return r
	}
	return jsonKeyReceipt{}
}
