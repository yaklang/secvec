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
		k.large = false
	}
	k.delayed.reset(0)
	k.delayedSource = k.delayedSource[:0]
	k.framed, k.failed = 0, 0
	k.sources = k.sources[:0]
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
	var f vecplan.LexicalKeys
	n, status, ok := o.OrderedKeys(f.Index[:])
	if !ok || status != 0 {
		return false
	}
	k.columns.put(i, f.Index[:n])
	k.shared++
	return true
}

// An unfolded header or a transformed whole spelling can require an
// independent source. Prefixes, regular operands and framed components
// are strictly committed above and cannot use this acquisition path.
func (k *parameterKeys) complete(params []ParamSlot) {
	for len(k.sources) < len(params) {
		k.register(false)
		k.sources[len(k.sources)-1] = keyMissing
		k.failed++
	}
	for i := range params {
		if k.sources[i] != keyIndependent && k.columns.rows[i] == nil && len(params[i].Value) > 0 {
			markUnavailable(params[i].Vec[:])
			markUnavailable(params[i].Vec2x[:])
		}
		if k.sources[i] != keyIndependent || k.columns.rows[i] != nil || len(params[i].Value) == 0 {
			continue
		}
		k.columns.acquire(i, params[i].Value)
		k.separate++
	}
}

// Capture the public value before substitutions. Its lexical spelling can
// differ from both the model operand and the request's joined assignment.
// Overflow candidates are compacted in a different namespace.
func (b *httpParamBatch) valueKeys(f *ragel.FieldFacts, start, end int, over bool) {
	k := b.keyPlan
	if k == nil || start == end {
		return
	}
	var keys vecplan.LexicalKeys
	count, st, present := k.sequence.Read(f.Role, start, end, keys.Index[:])
	a := &k.columns
	sources := k.sources
	if over {
		a = &k.delayed
		sources = k.delayedSource
	}
	i := len(a.rows) - 1
	// A bound source is never submitted a second time, even on an invalid
	// commitment. The explicit unavailable state propagates to the model.
	sources[i] = keyCommitted
	if !present || st != 0 || f.RawStart != start || f.RawEnd != end {
		k.failed++
		b.stats.mark(HTTPFieldDecodeLimit)
		b.pool.unavailable = true
		sources[i] = keyMissing
		return
	}
	a.put(i, keys.Index[:count])
	k.framed++
}

func (k *parameterKeys) delay(whole bool) {
	k.delayed.rows = append(k.delayed.rows, nil)
	k.delayedSource = append(k.delayedSource, keySource(whole))
}

func (k *parameterKeys) expand() {
	k.sources = append(k.sources, k.delayedSource...)
	k.columns.rows = append(k.columns.rows, k.delayed.rows...)
}

func (k *parameterKeys) promote(from, to int) {
	k.columns.rows[to] = k.columns.rows[from]
	k.sources[to] = k.sources[from]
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
	keyCommitted
	keyMissing
)

func keySource(whole bool) keyOrigin {
	if whole {
		return keyOnOperand
	}
	return keyIndependent
}
func (k *parameterKeys) sequenceFor(n int) *ragel.GramSequence {
	k.large = k.large || n > 32768
	return &k.sequence
}

// The exposed value is an exact leading interval. Other subscribers
// still need every byte of the operand.
func (b *httpParamBatch) addPrefixValue(loc ParamLocation, name, exposed string, src []byte) {
	b.addBytes(loc, name, exposed, src)
	if k := b.keyPlan; k != nil && len(exposed) > 0 {
		k.sources[len(k.sources)-1] = keyOnPrefix
	}
}

func (b *httpParamBatch) addWholeOverflow(loc ParamLocation, name, value string, src []byte) {
	b.addOverflow(loc, name, value, src)
	if k := b.keyPlan; k != nil {
		k.delayedSource[len(k.delayedSource)-1] = keyOnOperand
	}
}

// Bare keys are their own raw component. A spelling with an assignment
// separator interpreted as padding is the whole input instead. If the
// operand applies a substitution it has a different lexical spelling.
func (b *httpParamBatch) formKeys(key, val *ragel.FieldFacts, pair *ragel.FormPair, base int, assigned, over bool) {
	if b.keyPlan == nil {
		return
	}
	if assigned {
		b.valueKeys(val, base+pair.Equal+1, base+pair.End, over)
		return
	}
	if pair.Equal < 0 {
		b.valueKeys(key, base+pair.Start, base+pair.End, over)
		return
	}
	if !b.current.formPlus {
		sources := b.keyPlan.sources
		if over {
			sources = b.keyPlan.delayedSource
		}
		sources[len(sources)-1] = keyOnOperand
	}
}
