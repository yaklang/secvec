//go:build minirehs_regions

package secvec

import (
	"github.com/yaklang/minirehs/ragel"
)

func (x *HTTPValueVector) delta(s *ragel.StreamStats, acts ragel.ActionFacts) {
	var facts valueMeasures
	facts.raw(s)
	facts.normalized(s, acts)
	facts.delta(x)
}
