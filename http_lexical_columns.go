package secvec

import (
	"slices"
	"unsafe"

	"github.com/yaklang/secvec/vecplan"
)

// Each source slot owns its column until all stage scores and explanations
// have been materialized. Active indexes may be compacted at every stage.
// Nil denotes vector calibration. A non-nil row may contain zero keys.
type fieldKeyRows struct {
	rows  [][]uint16
	arena []uint16
}

func (a *fieldKeyRows) reset(n int) {
	clear(a.rows)
	a.rows = slices.Grow(a.rows[:0], n)[:n]
	a.arena = a.arena[:0]
}

func (a *fieldKeyRows) put(index int, keys []uint16) []uint16 {
	start := len(a.arena)
	a.arena = append(a.arena, keys...)
	if len(keys) == 0 {
		a.rows[index] = []uint16{}
	} else {
		a.rows[index] = a.arena[start:len(a.arena):len(a.arena)]
	}
	return a.rows[index]
}

// Independent ParamSlot submissions have a vector and a value, but no
// lexical subscription. Acquire only when a model needs the spelling.
// Never retain or expose the original bytes to a built-in head.
func (a *fieldKeyRows) acquire(i int, value string) []uint16 {
	if len(value) == 0 {
		return nil
	}
	if cached := a.rows[i]; cached != nil {
		return cached
	}
	var f vecplan.LexicalKeys
	f.Collect(unsafe.Slice(unsafe.StringData(value), len(value)))
	return a.put(i, f.Index[:f.Count])
}

func (a *fieldKeyRows) observation(index int, value string, ordered, custom bool, signal *lexicalSignal) (*lexicalSignal, []byte) {
	if len(value) == 0 || (!ordered && !custom) {
		return nil, nil
	}
	if ordered {
		signal.keys.Count = copy(signal.keys.Index[:], a.acquire(index, value))
	}
	if custom {
		return signal, []byte(value)
	}
	return signal, nil
}
