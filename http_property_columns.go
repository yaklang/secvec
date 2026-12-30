package secvec

import (
	"sync"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
	"github.com/yaklang/secvec/vecplan"
)

var requestOperands = sync.OnceValues(func() (*ragel.PropertyTokenPlan, error) {
	a, err := parameterActions()
	if err != nil {
		return nil, err
	}
	return plans.HeaderOperands(a)
})

func (b *httpParamBatch) subscribeHeaders(cols *ragel.PropertyColumns, limit int) (*ragel.PropertyTokens, error) {
	plan, err := requestOperands()
	if err != nil {
		return nil, err
	}
	a, err := standaloneActions()
	if err != nil {
		return nil, err
	}
	w := &b.pool
	if w.properties == nil {
		w.properties = new(ragel.PropertyTokens)
	}
	if w.values == nil {
		w.values = new(payloadFold)
	}
	t := w.properties
	if err := cols.SubscribeTokens(plan, t, w.values.bind(a, SensitivityBalanced, nil, nil)); err != nil {
		return nil, err
	}
	if k := b.keyPlan; k != nil {
		k.large = k.large || limit > 32768
		if err := t.SubscribeKeys(vecplan.LexicalKeyPlan(), limit, &k.headers); err != nil {
			return nil, err
		}
	}
	return t, nil
}

// The accepted spelling belongs to this property only. A selected column
// whose facts are missing must stay incomplete, never become a byte job.
func (b *httpParamBatch) addPropertyColumn(t *ragel.PropertyTokens, name, value string, field []byte, delayed bool) bool {
	start, end, status, selected := t.Selected()
	if !selected {
		return false
	}
	out, ok := t.Output()
	f := out.Facts()
	if !ok || status != 0 || end-start != len(field) || f.RawStart != start || f.RawEnd != end {
		b.stats.mark(HTTPFieldDecodeLimit)
		b.pool.unavailable = true
		out = ragel.FlowOutput{}
	}
	i := len(b.slots)
	if delayed {
		if !b.reserveCandidate(LocHeader, len(name)+len(field), vecplan.KeepOverflow(&f.Raw)) {
			return true
		}
		i = len(b.overflow)
		b.addWholeOverflow(LocHeader, name, value, field)
	} else {
		b.addWholeValue(LocHeader, name, value, field)
	}
	if k := b.keyPlan; k != nil && end > start {
		rows, sources := &k.columns, k.sources
		if delayed {
			rows, sources = &k.delayed, k.delayedSource
		}
		if k.capture(i, out, rows) {
			sources[i] = keyCommitted
		} else {
			sources[i] = keyMissing
			k.failed++
			b.stats.mark(HTTPFieldDecodeLimit)
			b.pool.unavailable = true
		}
	}
	b.commitColumn(i, start, end, out, delayed)
	return true
}
