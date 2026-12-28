//go:build minirehs_regions

package secvec

import "github.com/yaklang/minirehs/ragel"

// Only the still outstanding positional questions need a spelling.
// The grammar and vote are selected independently of those questions.
type argumentQuestion uint16

const (
	askLookup argumentQuestion = 1 << iota
	askXMLCall
	askServerCall
	askResource
)

type argumentDecision struct {
	kind        HTTPBehavior
	basis       HTTPBehaviorBasis
	need        argumentQuestion
	encoding    ragel.FieldEncoding
	changes     uint32
	selectQuery bool
}

type argumentGrammarRole struct {
	loc      ParamLocation
	encoding ragel.FieldEncoding
	language ragel.SyntaxLanguage
	width    int
	percents uint16
	transfer bool
}

func argumentContract(loc ParamLocation, width int, m *httpFieldMeta, st *ragel.StreamStats) (argumentGrammarRole, bool) {
	if m.argument == 0 || m.argument == ragel.SyntaxJSON || m.identifier || m.component != httpValueOnly || m.filename || m.truncated || m.broken || m.conflict || m.overflow || m.noTrack || st.BytesTotal != width || st.HasFences {
		return argumentGrammarRole{}, false
	}
	return argumentGrammarRole{loc: loc, encoding: argumentEncoding(loc, m), language: m.argument, width: width, percents: st.Freq['%'], transfer: !m.unfolded && !m.residual && m.invalidEscapes == 0}, true
}

// A raw Cookie vote is deliberately independent of the declared percent
// form. Only the field grammar can relate its own edit runs and offsets.
func (r argumentGrammarRole) decide(a ragel.ActionFacts, wire bool) (d argumentDecision) {
	var obs ragel.ReductionFacts
	if wire || r.encoding == ragel.FieldIdentity {
		obs = a.Reduction(ragel.TrackRaw)
	} else {
		obs = a.FieldReduction()
		mapping := obs.Coverage()
		if !mapping.Mapped || mapping.Encoding != r.encoding || mapping.Limited || mapping.Runs > ragel.MaxSyntaxEdits || mapping.ErrorAt != -1 || mapping.From != 0 || int(mapping.To) != r.width {
			return
		}
		if mapping.Changes != 0 {
			d.encoding, d.changes = mapping.Encoding, mapping.Changes
		}
	}
	var summary ragel.SyntaxSummary
	var registers ragel.TokenRegisters
	if obs.Summary.Read(&summary) == nil || obs.Registers.Read(&registers) == nil {
		return
	}
	if r.loc == LocCookie && !wire && (d.changes == 0 || int(d.changes) != int(r.percents) || int(summary.Processed)+2*int(d.changes) != r.width) {
		return argumentDecision{}
	}
	state := completedArgument(&summary, &registers)
	if r.loc == LocPath || r.loc == LocHeader {
		if state != nil && r.language == ragel.SyntaxSQL && r.transfer && state[argFacts]&argControl == 0 {
			if state.constructedComparison(&summary) {
				d.kind = HTTPBehaviorSQL
			} else {
				d.need = askXMLCall
			}
		}
		return
	}
	if state != nil {
		if r.language == argumentLookup {
			if state.mayBindElementLookup(&summary) {
				d.need = askLookup
			}
			return
		}
		if d.kind = state.behavior(&summary, r.language); d.kind != 0 {
			d.selectQuery = d.kind == HTTPBehaviorSQL && state.at(0) == argSelect
			d.basis = argumentSupport(state, d.changes != 0, d.kind, r.loc)
			return
		}
		if r.language == argumentWeb && state.wrappedCallBound(&summary) {
			d.kind = HTTPBehaviorActiveMarkup
			return
		}
		if r.language == ragel.SyntaxSQL && state.mayBindXMLProjection(&summary) {
			d.need = askXMLCall
		}
	}
	if r.language == argumentWeb {
		if !summary.Status.Incomplete() && uint64(summary.Processed) == summary.Bytes && uint64(summary.Tokens) == registers[argCount] &&
			(*argumentState)(&registers).mayBindServerCall() {
			d.need |= askServerCall
		}
		if state != nil && (summary.CSS.Functions != 0 || summary.Markup.Attributes != 0) {
			d.need |= askResource
		}
	}
	return
}

func (w *HTTPRegionWorkspace) publishArgument(index int, loc ParamLocation, d argumentDecision) {
	tier := httpBehaviorTier(d.kind, d.basis)
	if tier > w.context.evidenceTier {
		w.context.evidence = HTTPBehaviorEvidence{Kind: d.kind, Track: ragel.TrackRaw, Index: index, Location: loc}
		w.context.evidenceTier = tier
		if w.values.shadowing {
			w.values.basis = d.basis
		}
	}
	if d.changes != 0 && w.budget.source != nil {
		o := &w.budget.source.Fields[index]
		o.ArgumentEncoding, o.ArgumentChanges = d.encoding, d.changes
	}
}
