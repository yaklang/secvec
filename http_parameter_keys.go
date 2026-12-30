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

// A separate spelling (e.g. a physical folded header) is submitted at
// acquisition, before any model can see the field. No failure of a
// declared subscription selects this path.
func (k *parameterKeys) acquireIndependent(i int, value string) {
	if len(value) == 0 {
		return
	}
	if len(k.distinct.rows) == 0 {
		k.distinct.reset(len(k.sources))
	}
	k.distinct.acquire(i, value)
	k.separate++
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
	if from < len(k.distinct.rows) {
		k.distinct.rows[to] = k.distinct.rows[from]
	}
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
	sources := b.keyPlan.sources
	if over {
		sources = b.keyPlan.delayedSource
	}
	if !b.current.formPlus {
		sources[len(sources)-1] = keyOnOperand
	} else if pair.RawBase64Alphabet {
		// Only an alphabet-proven key followed by delimiter padding can
		// select the whole assignment here. Whitespace is not in that alphabet.
		sources[len(sources)-1] = keyUnspaced
	}
}
