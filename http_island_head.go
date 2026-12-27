//go:build minirehs_regions

package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"regexp"
	"strings"

	"github.com/yaklang/secvec/internal/fieldplan"
)

const (
	headQualified uint8 = 1 << iota
	headCmd
	headDisplay
	headChecked
)

// Compile leading trivia and all three identifier classes together. Only
// a word observed on this track needs its leading position verified. The
// negative case is already settled by the main stream's literal machine.
var islandPrefix = func() *ragel.ASCIIClassifier {
	const trivia = "(?:[\\x00-\\x20\\x7f]|~~~|\x60\x60\x60|/\\*(?:[^*]|\\*+[^*/])*\\*+/|--[^\\r\\n]*[\\r\\n])*"
	var expr [len(islandHeadClasses)]string
	for i, words := range islandHeadClasses {
		escaped := make([]string, len(words))
		for j, word := range words {
			escaped[j] = regexp.QuoteMeta(word)
		}
		expr[i] = trivia + "(?i:" + strings.Join(escaped, "|") + ")"
	}
	return fieldplan.CompileWireForms(expr[:]...)
}()

var headContinue = ragel.BuildByteSetMask("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_")

func islandHeadClass(b []byte) uint8 {
	bits, end := islandPrefix.LongestPrefix(b)
	if bits == 0 || end < len(b) && maskHas(&headContinue, b[end]) {
		return 0
	}
	return uint8(bits)
}

func (w *HTTPRegionWorkspace) islandHead(index int, st *ragel.StreamStats, b []byte, decoded bool) uint8 {
	tr := ragel.TrackRaw
	if decoded {
		tr = ragel.TrackDecoded
	}
	sc := w.embed.sc
	if sc == nil || st != &sc.Stats || w.postCache.index != index {
		return islandHeadClass(b)
	}
	h := &w.postCache.head[tr]
	if *h == 0 {
		facts := trackLiterals(sc, tr, len(b))
		if !facts.known {
			return islandHeadClass(b)
		}
		*h = headChecked
		if (facts.bits>>factHeadBase)&(1<<len(islandHeadClasses)-1) != 0 {
			*h |= islandHeadClass(b)
		}
	}
	return *h &^ headChecked
}

// Use the full rule outputs when available. A lazy stream needs only a
// leading class projection, with distinct raw and URL track evidence.
func (w *HTTPRegionWorkspace) refineIslandHead(index int, raw []byte, f httpParamRef, m *httpFieldMeta, st *ragel.StreamStats, g *islandGate) {
	sc := w.embed.sc
	ready := sc != nil && sc.MorphemeReady()
	if ready && (w.engine == nil || sc.Morpheme.Status == 0) {
		return
	}
	plain := st.URLEncBytes == 0 && !st.HasDecoded &&
		(f.loc != LocQuery && m.container != httpForm || st.RawByteMask[0]&(1<<'%'|1<<'+') == 0) &&
		(m.container != httpJSON || st.RawByteMask[1]&(1<<('\\'-64)) == 0)
	url := (f.loc == LocQuery || m.container == httpForm) && st.SingleLayerURL && st.HasDecoded
	if !plain && (!url || sc == nil || !ready && len(sc.NormBytes()) == 0) {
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
			if plain && sc.Morpheme.HasRawRule(id) || url && sc.Morpheme.HasRule(id) {
				heads |= 1 << i
			}
		}
	} else {
		heads = w.islandHead(index, st, raw, false)
		if url {
			heads |= w.islandHead(index, st, sc.NormBytes(), true)
		}
	}
	g.qualified = g.qualified && heads&headQualified != 0
	if checkDispatch {
		g.dispatch = heads&headCmd != 0 || mask0&(1<<'#') != 0 && heads&headDisplay != 0
	}
}
