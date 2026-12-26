package secvec

import "github.com/yaklang/minirehs/morpheme"

func taggedShape(mask [4]uint64) bool {
	const head = 1<<'!' | 1<<'/' | 1<<'(' | 1<<')' | 1<<'.'
	const body = 1<<('{'-64) | 1<<('}'-64)
	return mask[0]&head == head && mask[1]&body == body
}

// A tagged function with a complete member operation is a contextual
// deserialization observation. It says nothing about the receiver's
// choice of schema and cannot authorize a block.
func taggedCallableDecision(w *morpheme.Workspace) islandDecision {
	d, ok := w.CompleteTaggedCallable()
	if !ok || !d.TypeIs("js", "function") {
		return islandDecision{}
	}
	return islandDecision{start: d.RawStart, end: d.RawEnd, decoded: d.View != morpheme.ViewRaw, family: ClassDeserialization, typedSource: true, contextual: true, structural: true, recover: true}
}
