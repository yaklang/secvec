package secvec

import "github.com/yaklang/minirehs/ragel"

// reactiveMorphemeSpec holds precompiled single-pass reactive morpheme/token
// rule IDs and 256-bit group masks partitioned across 4 disjoint sub-domains so
// online HTTP/Payload behavior & island gates dispatch in O(1) from sc.Morpheme.
type reactiveMorphemeSpec struct {
	cb    reactiveCallbacksSpec
	web   reactiveWebDataSpec
	proto reactiveProtocolIOSpec
	gate  reactiveGateSpec
}

func registerReactiveMorpheme(b *ragel.Builder, s *embedRulesSpec) {
	registerReactiveCallbacks(b, s)
	registerReactiveWebData(b, s)
	registerReactiveProtocolIO(b, s)
	registerReactiveGate(b, s)
}

func reactiveSetRuleBit(mask *[4]uint64, id ragel.MorphemeRuleID) {
	if uint(id) < ragel.MaxMorphemeRules {
		mask[id>>6] |= uint64(1) << (id & 63)
	}
}

func reactiveAddPhraseRule(b *ragel.Builder, name string, phrase string) ragel.MorphemeRuleID {
	steps := b.ParseMorphemePhrase(phrase)
	return b.AddMorphemeRule(name, steps...)
}

func reactiveTrackHasRule(sc *ragel.Scratch, tr ragel.TrackKind, id ragel.MorphemeRuleID) bool {
	if tr == ragel.TrackDecoded {
		return sc.Morpheme.HasNormRule(id)
	}
	return sc.Morpheme.HasRawRule(id)
}

func reactiveTrackHasAny(sc *ragel.Scratch, tr ragel.TrackKind, mask *[4]uint64) bool {
	if tr == ragel.TrackDecoded {
		h := &sc.Morpheme.NormHits
		return ((h[0] & mask[0]) | (h[1] & mask[1]) | (h[2] & mask[2]) | (h[3] & mask[3])) != 0
	}
	h := &sc.Morpheme.RawHits
	return ((h[0] & mask[0]) | (h[1] & mask[1]) | (h[2] & mask[2]) | (h[3] & mask[3])) != 0
}
