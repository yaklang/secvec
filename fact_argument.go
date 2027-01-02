package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fielddecision"
	"github.com/yaklang/secvec/internal/fieldplan"
)

// An argument can explain an observation, but cannot substitute for a
// missing vector or for the enclosing HTTP/payload policy.
type argumentEvidence struct {
	origin fieldOrigin
	role   int32
}

func phraseRole(o ragel.FlowOutput, v *ragel.ViewFacts) (int32, ragel.GrammarStatus) {
	// Width is part of the language, independent of observer budgets.
	if v.Bytes < 6 || v.Bytes > 512 {
		return 0, 0
	}
	f, ok := o.Phrase(v.View)
	if !ok || f.Status != 0 || f.Output&fieldplan.PhraseComplete == 0 {
		return 0, f.Status
	}
	return committedArgument(f.Output)
}

func committedArgument(output uint64) (int32, ragel.GrammarStatus) {
	switch output & (fieldplan.PhrasePipeline | fieldplan.PhraseExpression | fieldplan.PhraseAddress) {
	case fieldplan.PhrasePipeline:
		return fielddecision.PipelineArgument, 0
	case fieldplan.PhraseExpression:
		return fielddecision.ExpressionArgument, 0
	case fieldplan.PhraseAddress:
		return fielddecision.AddressArgument, 0
	case 0:
		return fielddecision.CommandArgument, 0
	default:
		return 0, ragel.Invalid
	}
}

func (p *fieldProjection) commitArgument(o ragel.FlowOutput, f *ragel.FieldFacts, origin fieldOrigin) {
	if origin.id.Discontinuous || f.Status != 0 {
		return
	}
	var a fielddecision.ArgumentFacts
	var status ragel.GrammarStatus
	a.Raw, status = phraseRole(o, &f.Raw)
	if !o.Alias() && f.Derived.View != ragel.RawView {
		role, st := phraseRole(o, &f.Derived)
		a.HasDerived, a.Derived = true, role
		status |= st
	}
	p.coverage.status |= status
	if status != 0 || p.argument.role != 0 {
		return
	}
	if role, changed := a.Selected(); role != 0 {
		if changed {
			origin.view = f.Derived.View
		}
		p.argument = argumentEvidence{origin: origin, role: role}
	}
}
