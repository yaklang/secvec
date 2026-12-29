package secvec

import (
	"sync"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/vecplan"
)

// Borrowed only until the HTTP chain has finished. Whole-source bindings
// are declared at the physical producer, before string ownership changes.
// Equal lengths are insufficient to turn a value into its enclosing pair.
type parameterKeys struct {
	columns          fieldKeyRows
	whole            []bool
	shared, separate int
}

var parameterKeysPool = sync.Pool{New: func() any { return new(parameterKeys) }}

func (k *parameterKeys) begin() {
	k.columns.reset(0)
	k.whole = k.whole[:0]
	k.shared, k.separate = 0, 0
}
func (k *parameterKeys) release() {
	if cap(k.columns.rows) > 256 || cap(k.columns.arena) > 1<<19 {
		return
	}
	k.begin()
	parameterKeysPool.Put(k)
}

func (k *parameterKeys) register(whole bool) {
	k.columns.rows = append(k.columns.rows, nil)
	k.whole = append(k.whole, whole)
}

func (k *parameterKeys) insert(i int) {
	k.whole[len(k.whole)-1] = true
	moveLastTo(k.whole, i)
	moveLastTo(k.columns.rows, i)
}

func (b *httpParamBatch) addWholeValue(loc ParamLocation, name, value string, source []byte) {
	b.addBytes(loc, name, value, source)
	if k := b.keyPlan; k != nil {
		k.whole[len(k.whole)-1] = true
	}
}

// A subscribed source that failed to commit must stay unavailable. Do
// not run the independent spelling adapter to repair a failed observation.
func (k *parameterKeys) commit(i int, o ragel.FlowOutput) bool {
	var f vecplan.LexicalKeys
	n, status, ok := o.OrderedKeys(f.Index[:])
	if !ok || status != 0 {
		return false
	}
	k.columns.put(i, f.Index[:n])
	k.shared++
	return true
}

// Unbound values (for example, a prefix of a binary part) are independent
// of the spelling used for embedding. Submit each exactly once before
// scoring. Overflow promotion appends slots in wire order.
func (k *parameterKeys) complete(params []ParamSlot) {
	for len(k.whole) < len(params) {
		k.register(false)
	}
	for i := range params {
		if k.whole[i] || k.columns.rows[i] != nil || len(params[i].Value) == 0 {
			continue
		}
		k.columns.acquire(i, params[i].Value)
		k.separate++
	}
}
