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
	// A nested list may bind its own sequence before the next property.
	headers          ragel.GramSequence
	distinct         fieldKeyRows
	sequence         ragel.GramSequence
	large            bool
	delayed          fieldKeyRows
	delayedSource    []keyOrigin
	framed, failed   int
	columns          fieldKeyRows
	sources          []keyOrigin
	shared, separate int
}

var parameterKeysPool = sync.Pool{New: func() any { return new(parameterKeys) }}

func (k *parameterKeys) begin() {
	k.columns.reset(0)
	if k.large {
		k.sequence = ragel.GramSequence{}
		k.headers = ragel.GramSequence{}
		k.large = false
	}
	k.distinct.reset(0)
	k.delayed.reset(0)
	k.delayedSource = k.delayedSource[:0]
	k.framed, k.failed = 0, 0
	k.sources = k.sources[:0]
	k.shared, k.separate = 0, 0
}
func (k *parameterKeys) release() {
	if cap(k.columns.rows) > 256 || cap(k.distinct.arena) > 1<<19 || cap(k.columns.arena) > 1<<19 {
		return
	}
	k.begin()
	parameterKeysPool.Put(k)
}

func (k *parameterKeys) register(whole bool) {
	k.columns.rows = append(k.columns.rows, nil)
	k.sources = append(k.sources, keySource(whole))
}

func (k *parameterKeys) insert(i int) {
	k.sources[len(k.sources)-1] = keyOnOperand
	moveLastTo(k.sources, i)
	moveLastTo(k.columns.rows, i)
}

func (b *httpParamBatch) addWholeValue(loc ParamLocation, name, value string, source []byte) {
	b.addBytes(loc, name, value, source)
	if k := b.keyPlan; k != nil {
		k.sources[len(k.sources)-1] = keyOnOperand
	}
}

// A subscribed source that failed to commit must stay unavailable. Do
// not run the independent spelling adapter to repair a failed observation.
func (k *parameterKeys) commit(i int, o ragel.FlowOutput) bool {
	return k.capture(i, o, &k.columns)
}
func (k *parameterKeys) capture(i int, o ragel.FlowOutput, rows *fieldKeyRows) bool {
	var f vecplan.LexicalKeys
	n, status, ok := o.OrderedKeys(f.Index[:])
	if !ok || status != 0 {
		return false
	}
	rows.put(i, f.Index[:n])
	k.shared++
	return true
}

// Install captured rows only. Never read an independent spelling or
// retry a failed observation during ranking or explanation.
func (k *parameterKeys) complete(params []ParamSlot) {
	for len(k.sources) < len(params) {
		k.register(false)
		k.sources[len(k.sources)-1] = keyMissing
		k.failed++
	}
	for i := range params {
		if k.sources[i] == keyIndependent && i < len(k.distinct.rows) {
			k.columns.rows[i] = k.distinct.rows[i]
		}
		if k.columns.rows[i] == nil && len(params[i].Value) > 0 {
			markUnavailable(params[i].Vec[:])
			markUnavailable(params[i].Vec2x[:])
		}
	}
}

func (k *parameterKeys) delay(whole bool) {
	k.delayed.rows = append(k.delayed.rows, nil)
	k.delayedSource = append(k.delayedSource, keySource(whole))
}

func (k *parameterKeys) expand() {
	k.sources = append(k.sources, k.delayedSource...)
	k.columns.rows = append(k.columns.rows, k.delayed.rows...)
}

func (k *parameterKeys) trim(n int) {
	clear(k.columns.rows[n:])
	k.columns.rows = k.columns.rows[:n]
	k.sources = k.sources[:n]
}

type keyOrigin uint8

const (
	keyIndependent keyOrigin = iota
	keyOnOperand
	keyOnPrefix
	keyUnspaced
	keyCommitted
	keyMissing
)

func keySource(whole bool) keyOrigin {
	if whole {
		return keyOnOperand
	}
	return keyIndependent
}
