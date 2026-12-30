package secvec

import (
	"sync"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
	"github.com/yaklang/secvec/vecplan"
)

var jsonOperandPlan = sync.OnceValues(func() (*ragel.TokenColumnPlan, error) {
	a, err := parameterActions()
	if err != nil {
		return nil, err
	}
	return plans.JSONOperand(a)
})

func (b *httpParamBatch) subscribeJSONValues(r *jsonWireCursor, limit int) error {
	plan, err := jsonOperandPlan()
	if err != nil {
		return err
	}
	a, err := standaloneActions()
	if err != nil {
		return err
	}
	w := &b.pool
	if w.tokens == nil {
		w.tokens = new(ragel.TokenColumn)
	}
	if w.values == nil {
		w.values = new(payloadFold)
	}
	if err := r.SubscribeValues(plan, w.tokens, w.values.bind(a, SensitivityBalanced, nil, nil)); err != nil {
		return err
	}
	if k := b.keyPlan; k != nil {
		return w.tokens.SubscribeKeys(vecplan.LexicalKeyPlan(), limit, k.sequenceFor(limit))
	}
	return nil
}

func (b *httpParamBatch) commitJSONValue(start, width int, deferred bool) {
	o, _ := b.pool.tokens.Output()
	f := o.Facts()
	i := len(b.slots) - 1
	if deferred {
		i = len(b.overflow) - 1
	}
	b.valueKeys(&f, start, start+width, deferred)
	b.commitColumn(i, start, start+width, o, deferred)
}

func (b *httpParamBatch) reserveJSONValue(size int) bool {
	o, _ := b.pool.tokens.Output()
	f := o.Facts()
	return b.reserveCandidate(LocBody, size, vecplan.KeepOverflow(&f.Raw))
}
