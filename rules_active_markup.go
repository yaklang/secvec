package secvec

import "github.com/yaklang/minirehs/ragel"

func behaviorScalar(v *PVec2x) bool {
	return v[Dim2xSuppressSourceCode] == 0 && v[Dim2xSuppressArticleHTML] == 0 && v[Dim2xSuppressMinifiedJS] == 0
}

// Link an obfuscation witness to one enclosing script element. The
// opener and closer also feed several correlated lexical dimensions.
func packedScript(sc *ragel.Scratch, e *payloadRulesEngine, tr ragel.TrackKind, data []byte) bool {
	return packedScriptIDs(sc, &e.ids, tr, data)
}

func packedScriptIDs(sc *ragel.Scratch, ids *payloadChainIDs, tr ragel.TrackKind, data []byte) bool {
	const closeTag = "</script>"
	n := len(data)
	if n < len(closeTag) || sc.TrackUnfencedHits(tr, ids.xssScriptOpen) != 1 {
		return false
	}
	open, ok := unfencedSpan(sc, tr, ids.xssScriptOpen)
	if !ok || open.from != 0 || open.to > n || data[open.to-1] != '>' {
		return false
	}
	end, ok := unfencedSpan(sc, tr, ids.xssDangerTagSink)
	if !ok || end.from != 0 || end.to != n || !httpEqualFold(data[n-len(closeTag):], closeTag) {
		return false
	}
	inner, ok := unfencedSpan(sc, tr, ids.packerObfusc)
	return ok && inner.from >= open.to && inner.to <= n-len(closeTag)
}

func activeAttribute(sc *ragel.Scratch, e *payloadRulesEngine, tr ragel.TrackKind) (start, end int) {
	if sc == nil {
		return 0, 0
	}
	return (trackRelations{a: sc.Actions(), tr: tr}).attribute(&e.regs, sc.Stats.BytesTotal)
}

func activeAttributeOutput(out ragel.RegionOutput, e *payloadRulesEngine, tr ragel.TrackKind) (start, end int) {
	return (trackRelations{a: out.Actions(), tr: tr}).attribute(&e.regs, out.Width())
}
