//go:build minirehs_regions

package secvec

import (
	"github.com/yaklang/minirehs/ragel"
)

// An intact protocol column proves only the declared syntax. Effects,
// name bindings, derivatives and message policy are independent gates.
func (c *referenceColumn) literal(v ragel.ViewProfile) bool {
	if c == nil || c.status != 0 || v.Width != c.end-c.start {
		return false
	}
	_, _, ok := publicAlphabet(v.Width, &v.Mask, urlLiteral)
	return ok && projectPublicReference(&c.source, v.Width, c.last, false, false)
}
