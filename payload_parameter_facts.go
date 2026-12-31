//go:build minirehs_regions

package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/vecplan"
	"sync"
)

// Literal cues, raw semantic relations and the declared view classifiers
// are compiled together. Policy state belongs to a consumer, never a lane.
type parameterPlan struct {
	program *ragel.Program
	header  *ragel.TrackClassifier
	reduce  *ragel.RegionReduction[*ragel.ColumnFormReader]
}

var parameterSubscription = sync.OnceValues(func() (*parameterPlan, error) {
	grammar, err := vecplan.ParameterRelations(1 << 16)
	if err != nil {
		return nil, err
	}
	reduction, err := ragel.CompileRegionReduction(0, grammar.Reader)
	if err != nil {
		return nil, err
	}
	header := vecplan.ParameterHeaders()
	var bind error
	p, err := ragel.CompileMergedWithOptions(nil, ragel.ModuleFunc{ModuleName: "parameter_views", Build: func(b *ragel.Builder) {
		b.ObserveMasks(peelDictionary, markupTerms.LiteralMask, fieldLexMask)
		bind = b.ObserveClassifier(header)
	}})
	if err != nil {
		return nil, err
	}
	if bind != nil {
		return nil, bind
	}
	return &parameterPlan{p, header, reduction}, nil
})

type parameterFacts struct {
	cues      [2]uint64
	forms     uint64
	foldedEnd int
	mask      [4]uint64
}

func (p *parameterPlan) capture(a ragel.FlowActions, relations ragel.ColumnFormsResult) (parameterFacts, bool) {
	if relations.Status != 0 || !a.FromProgram(p.program) || a.Status() != 0 {
		return parameterFacts{}, false
	}
	st := a.Statistics()
	v, ok := a.Literals(ragel.TrackRaw).Mask(peelDictionary)
	if !ok || st.BytesTotal != relations.Width {
		return parameterFacts{}, false
	}
	f := parameterFacts{cues: v, forms: relations.Forms, mask: st.RawByteMask}
	for _, s := range relations.Spans {
		if s.Valid && (f.foldedEnd == 0 || s.Through < f.foldedEnd) {
			f.foldedEnd = s.Through
		}
	}
	return f, true
}
func (p *parameterPlan) pathHeader(a ragel.FlowActions) (HTTPBehavior, bool) {
	if a.Status() != 0 || !a.FromProgram(p.program) {
		return 0, false
	}
	st := a.Statistics()
	track := ragel.TrackRaw
	if st.HasDecoded {
		track = ragel.TrackDecoded
	}
	bits, ok := a.Literals(track).Classes(p.header)
	if !ok {
		return 0, false
	}
	if bits&1 != 0 && bits&2 == 0 {
		return HTTPBehaviorSmuggling, true
	}
	return 0, true
}
func (f parameterFacts) search() bool {
	return f.forms&(vecplan.ParameterSearch|vecplan.ParameterDuplicateSearch) == vecplan.ParameterSearch
}
func (f parameterFacts) filter() bool  { return f.forms&vecplan.ParameterFilter != 0 }
func (f parameterFacts) bracket() bool { return f.foldedEnd > 0 && f.foldedEnd <= 2048 }

func (f parameterFacts) markup(cue peelCue) HTTPBehavior {
	if cue&(cueAction|cueEmbed|cueScript) != 0 && f.forms&(vecplan.ParameterEvent|vecplan.ParameterScript|vecplan.ParameterFrame) != 0 {
		return HTTPBehaviorActiveMarkup
	}
	if cue&cueReceiver != 0 && f.bracket() {
		return HTTPBehaviorActiveMarkup
	}
	return 0
}
func (f parameterFacts) direct(cue peelCue) HTTPBehavior {
	switch {
	case cue&cueDatabase != 0 && f.forms&(vecplan.ParameterMutation|vecplan.ParameterQuery) != 0,
		f.filter(),
		cue&cueUnion != 0 && f.forms&vecplan.ParameterUnion != 0,
		f.forms&vecplan.ParameterPredicate != 0:
		return HTTPBehaviorSQL
	case cue&cueTag != 0 && f.forms&vecplan.ParameterProgram != 0:
		return HTTPBehaviorServerScript
	case cue&(cueShell|cueDirect) != 0 && f.forms&vecplan.ParameterExecution != 0:
		return HTTPBehaviorCommand
	case cue&cueVM != 0 && f.forms&vecplan.ParameterInterpolation != 0, f.forms&vecplan.ParameterTemplate != 0:
		return HTTPBehaviorTemplateProbe
	case cue&cuePath != 0 && f.forms&vecplan.ParameterResource != 0:
		return HTTPBehaviorSystemPath
	}
	return 0
}
func (f parameterFacts) peeled(cue peelCue) HTTPBehavior {
	if v := f.direct(cue); v != 0 {
		return v
	}
	if f.forms&vecplan.ParameterNumericMarkup != 0 {
		return HTTPBehaviorActiveMarkup
	}
	return f.markup(cue)
}
func (f parameterFacts) combined() HTTPBehavior {
	// A complete source relation owns its position. Numeric encodings and
	// computed members can be active without any complete literal call.
	if v := f.direct(peelCue(f.cues[0])); v != 0 {
		return v
	}
	if f.forms&(vecplan.ParameterEvent|vecplan.ParameterScript|vecplan.ParameterFrame|vecplan.ParameterNumericMarkup) != 0 || f.bracket() {
		return HTTPBehaviorActiveMarkup
	}
	return 0
}

type parameterPolicy struct {
	facts     parameterFacts
	completed uint8
	decisions [5]HTTPBehavior
}

func (p *parameterPolicy) selectChecks(markup, direct, peeled, masked bool) HTTPBehavior {
	const all = peelCue((1 << cueBitCount) - 1)
	cue := all
	offset := 0
	if masked {
		offset = 2
		cue = peelCue(p.facts.cues[0])
	}
	for i, enable := range [...]bool{markup, direct, peeled} {
		if !enable {
			continue
		}
		index := i + offset
		if i == 2 {
			index = 4
		}
		if p.completed&(1<<index) == 0 {
			switch i {
			case 0:
				p.decisions[index] = p.facts.markup(cue)
			case 1:
				p.decisions[index] = p.facts.direct(cue)
			case 2:
				p.decisions[index] = p.facts.peeled(peelCue(p.facts.cues[0]))
			}
			p.completed |= 1 << index
		}
		if v := p.decisions[index]; v != 0 {
			return v
		}
	}
	return 0
}
