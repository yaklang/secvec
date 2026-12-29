package secvec

import "github.com/yaklang/minirehs/ragel"

// NewPayloadActionCheck creates an independent reader for offline
// comparisons against the compiled payload declarations. Use pureGo
// to force the portable kernel. Call Close after use. During detection,
// subscribe with FieldSession.ObserveActions to use the current pass.
func NewPayloadActionCheck(pureGo bool) (*ragel.ClosedActions, error) {
	a, err := standaloneActions()
	if err != nil {
		return nil, err
	}
	return a.plan.NewClosedActions(pureGo)
}

// PayloadActionOptions selects independent measurements for an offline
// comparison. Omitted measurements stay inactive. The vocabulary, role
// table, decode budget and field limit belong to the payload declaration.
type PayloadActionOptions struct {
	InlineDecode, Base64, Morphology, Sketch12 bool
}

// Compile builds an immutable action view for differential checks. It
// does not change the subscribed production plan or expose scanner state.
func (o PayloadActionOptions) Compile() (*ragel.FlowActionPlan, error) {
	program, _ := declaredPayload()
	opts := ragel.StreamOptions{
		EnableInlineDecode: o.InlineDecode, MaxDecodeBytes: summaryDecodeBytes,
		EnableBase64Peek: o.Base64, CollectMorphology: o.Morphology, EnableSketch12: o.Sketch12,
	}
	if o.Morphology {
		opts.RoleLUT = &syntaxRoleLUT
	}
	return ragel.CompileFlowActions(program, ragel.FlowActionSpec{MaxBytes: 65536, Lookahead: 384, Options: opts})
}
