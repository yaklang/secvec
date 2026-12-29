//go:build minirehs_regions

package secvec

import "github.com/yaklang/minirehs/ragel"

const (
	headQualified uint8 = 1 << iota
	headCmd
	headDisplay
	headChecked
)

func islandHeadClass(b []byte) uint8 {
	bits, end := islandPrefix.LongestPrefix(b)
	if bits == 0 || end < len(b) && maskHas(&headContinue, b[end]) {
		return 0
	}
	return uint8(bits)
}

func (w *HTTPRegionWorkspace) islandHeadOutput(index int, tr ragel.TrackKind, out ragel.RegionOutput) uint8 {
	if w.postCache.index != index {
		bits, known := out.Literals(tr).Bits()
		if known && (bits>>factHeadBase)&(1<<len(islandHeadClasses)-1) == 0 {
			return 0
		}
		acts := out.Actions()
		cls, _ := acts.Classes(tr, islandTrackClassifier)
		return uint8(cls) & 0x7
	}
	h := &w.postCache.head[tr]
	if *h == 0 {
		*h = headChecked
		bits, known := out.Literals(tr).Bits()
		if !known || (bits>>factHeadBase)&(1<<len(islandHeadClasses)-1) != 0 {
			acts := out.Actions()
			cls, _ := acts.Classes(tr, islandTrackClassifier)
			*h |= uint8(cls) & 0x7
		}
	}
	return *h &^ headChecked
}

func (w *HTTPRegionWorkspace) refineIslandHead(index int, out ragel.RegionOutput, f httpParamRef, m *httpFieldMeta, st *ragel.StreamStats, g *islandGate) {
	ms, ready := out.Facts().MorphemeIfReady()
	if ready && (w.engine == nil || ms.Status == 0) {
		return
	}
	plain := st.URLEncBytes == 0 && !st.HasDecoded &&
		(f.loc != LocQuery && m.container != httpForm || st.RawByteMask[0]&(1<<'%'|1<<'+') == 0) &&
		(m.container != httpJSON || st.RawByteMask[1]&(1<<('\\'-64)) == 0)
	url := (f.loc == LocQuery || m.container == httpForm) && st.SingleLayerURL && st.HasDecoded && out.Meta().Length(ragel.TrackDecoded) > 0
	if !plain && !url {
		return
	}
	mask0 := st.RawByteMask[0] | st.NormByteMask[0]
	mask1 := st.RawByteMask[1] | st.NormByteMask[1]
	if plain && st.RawByteMask[0]&(1<<',') != 0 {
		g.qualified = false
	}
	checkDispatch := g.dispatch && mask0&(1<<';'|1<<'&'|1<<'>') == 0 && mask1&(1<<('|'-64)) == 0 &&
		!attachedShape(st.RawTrim, st.RawByteMask) && !(st.HasDecoded && attachedShape(st.NormTrim, st.NormByteMask))
	if !g.qualified && !checkDispatch {
		return
	}
	var heads uint8
	if ready {
		rg := &w.engine.reactive.gate
		for i, id := range [...]ragel.MorphemeRuleID{rg.qualifiedHead, rg.dispatchCmdHead, rg.dispatchDisplayHead} {
			if plain && ms.HasRawRule(id) || url && ms.HasRule(id) {
				heads |= 1 << i
			}
		}
	} else {
		if plain {
			heads = w.islandHeadOutput(index, ragel.TrackRaw, out)
		}
		if url {
			heads |= w.islandHeadOutput(index, ragel.TrackDecoded, out)
		}
	}
	g.qualified = g.qualified && heads&headQualified != 0
	if checkDispatch {
		g.dispatch = heads&headCmd != 0 || mask0&(1<<'#') != 0 && heads&headDisplay != 0
	}
}
