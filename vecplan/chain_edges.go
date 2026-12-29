package vecplan

import "github.com/yaklang/minirehs/ragel"

// ComparisonEdges is passive. An equality shaped like two single digits
// needs the surrounding digit classes, even when its chain has a longer
// leading phrase. Other shapes retain the original chain semantics.
var comparisonEdges = func() *ragel.ChainEdgePlan {
	const digits = "0123456789"
	p, e := ragel.CompileChainEdges(ragel.ChainEdgeSpec{Tracks: ragel.TrackMaskRaw | ragel.TrackMaskDecoded,
		Suffix: []string{digits, "=", digits}, Before: digits, After: digits})
	if e != nil {
		panic(e)
	}
	return p
}()

func DeclareComparisonEdges(b *ragel.Builder, chains ...ragel.ChainID) {
	for _, id := range chains {
		if e := b.ObserveChainEdges(id, comparisonEdges); e != nil {
			panic(e)
		}
	}
}

func ComparisonBounded(a ragel.ActionFacts, tr ragel.TrackKind, c ragel.ChainID) bool {
	e, ok := a.ChainEdges(tr, c, comparisonEdges)
	return ok && (!e.Suffix || !e.Before && !e.After)
}
