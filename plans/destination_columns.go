package plans

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/vecplan"
)

// BindDestinations adds a dependent reduction to the selected scalar
// stream. Physical framing, labels, header values and file data have
// independent roles. A parameter-only plan never needs this reduction.
func BindDestinations(src []ragel.FlowSource, mask uint64) {
	for i := range src {
		if src[i].Kind != FlowRequest {
			continue
		}
		for k := range src[i].Bindings {
			port := &src[i].Bindings[k]
			if mask&(1<<port.Part) == 0 {
				continue
			}
			switch port.Part {
			case FlowQueryValue, FlowFormValue, FlowJSONString:
				port.Resolved = vecplan.DestinationSyntax()
			}
		}
	}
}
