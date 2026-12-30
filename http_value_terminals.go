//go:build minirehs_regions

package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
	"github.com/yaklang/secvec/vecplan"
	"sync"
)

var rankedRunPlans = sync.OnceValues(func() ([2]*ragel.TerminalActionPlan, error) { return plans.ValueTerminals(nil) })

var rankedValuePlans = sync.OnceValues(func() ([2]*ragel.TerminalActionPlan, error) {
	var r [2]*ragel.TerminalActionPlan
	prog, _ := declaredPayload()
	a, err := ragel.CompileFlowActions(prog, vecplan.RankedValueActions())
	if err != nil {
		return r, err
	}
	return plans.ValueTerminals(a)
})

func (s *httpValueScratch) bindTerminal(idx int) (*ragel.TerminalActionPlan, *ragel.TerminalActions, error) {
	binding := rankedRunPlans
	if s.active && !s.filtering {
		binding = rankedValuePlans
	}
	p, err := binding()
	if err != nil {
		return nil, nil, err
	}
	if s.reader == nil {
		s.reader = new(ragel.TerminalActions)
	}
	return p[idx], s.reader, nil
}

func (s *httpValueScratch) subscribeForm(p *ragel.FormProjection) error {
	plan, reader, err := s.bindTerminal(0)
	if err != nil {
		return err
	}
	return p.SubscribeTerminal(plan, reader)
}
func (s *httpValueScratch) subscribeList(p *ragel.ListProjection) error {
	plan, reader, err := s.bindTerminal(1)
	if err != nil {
		return err
	}
	return p.SubscribeTerminal(plan, reader)
}

func (s *httpValueScratch) measureValue(id, ordinal, start, end int) (ok, same bool) {
	valid, link := s.reader.Claim(ordinal, start, end)
	if !valid || !s.active || s.filtering {
		return valid, link
	}
	a, ok := s.reader.Output(start, end)
	if !ok || a.Status() != 0 {
		return false, false
	}
	stats := a.Statistics()
	if stats.BytesTotal != end-start || end <= start {
		return false, false
	}
	var m valueMeasures
	m.raw(&stats)
	if stats.HasDecoded && stats.NormLen > 0 {
		m.normalized(&stats, a.Results())
	}
	for len(s.submitted) <= id {
		s.submitted = append(s.submitted, valueMeasures{})
	}
	s.submitted[id] = m
	return true, link
}
