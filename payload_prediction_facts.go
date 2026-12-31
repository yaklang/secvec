package secvec

import (
	"github.com/yaklang/secvec/vecplan"
	"math"
	"slices"
)

// Only the input to pure, non-tracing inference may be shared. Evidence,
// occurrence order, spans, context, and final decisions belong to each
// individual interval even on a hit. The caller resets the table at both
// ends of a request. There is no global cache.
type payloadPredictionFacts struct {
	entries    [4]payloadPredictionEntry
	next, hits int
}
type payloadPredictionEntry struct {
	model   *Model
	vector  [DimPVec2x]uint32
	lexical bool
	words   vecplan.LexicalKeys
	result  Prediction
}

func (f *payloadPredictionFacts) reset()              { *f = payloadPredictionFacts{} }
func (f *payloadPredictionFacts) predictionHits() int { return f.hits }
func (f *payloadPredictionFacts) predict(m *Model, v *PVec2x, x *lexicalSignal, tr *familyTrace) Prediction {
	if tr != nil || m == nil || x != nil && (!m.usesOrderedKeys() || x.keys.Count < 0 || x.keys.Count > len(x.keys.Index)) {
		return m.predictAcquired(v[:], x, false, true, nil, tr)
	}
	var vector [DimPVec2x]uint32
	for i, z := range v {
		vector[i] = math.Float32bits(z)
	}
	for i := range f.entries {
		e := &f.entries[i]
		if e.model != m || e.lexical != (x != nil) || e.vector != vector {
			continue
		}
		if x != nil && (e.words.Count != x.keys.Count || !slices.Equal(e.words.Index[:e.words.Count], x.keys.Index[:x.keys.Count])) {
			continue
		}
		f.hits++
		return e.result
	}
	r := m.predictAcquired(v[:], x, false, true, nil, nil)
	// A future head that returns owned auxiliary slices must not alias
	// those across deliveries.
	if r.TopK == nil && r.TopDrivers == nil && r.ATTACK == nil {
		e := &f.entries[f.next]
		*e = payloadPredictionEntry{model: m, vector: vector, lexical: x != nil, result: r}
		if x != nil {
			e.words.Count = x.keys.Count
			copy(e.words.Index[:], x.keys.Index[:x.keys.Count])
		}
		f.next = (f.next + 1) % len(f.entries)
	}
	return r
}
