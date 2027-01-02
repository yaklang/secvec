package vecplan

import "github.com/yaklang/minirehs/ragel"

// DocumentOutputs binds the document reducer to the two representative
// prefix limits, the dense suffix and the local anchor/element policies.
// The compiler emits only lanes requested by a subscribed consumer.
func DocumentOutputs() ragel.ActionViews {
	return ragel.ShortPrefix | ragel.LongPrefix | ragel.ShortTail | ragel.LocalAnchor | ragel.LocalPrefix
}

// OperatorIntervals asks for physical source sections only on the diagnostic
// lane, and only when the model selects a different spelling.
func OperatorIntervals(p *ragel.FlowActionPlan) (*ragel.FlowActionPlan, error) {
	return p.WithSourceIntervals()
}
