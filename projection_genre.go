package secvec

import (
	"math"

	"github.com/yaklang/minirehs/ragel"
)

// genreInput has no path back to the field or its recognizers. The
// normalized subscriber is prefix-limited, the wire histogram is not.
type genreInput struct {
	stats   *ragel.StreamStats
	actions ragel.ActionFacts
	flags   *payloadFlagIDs
	slots   *payloadSlotIDs
}

func (in genreInput) outerJSON(t ragel.TrackKind) bool {
	return trackTrimStats(in.stats, t == ragel.TrackDecoded).TrimLen >= 4 && in.actions.Flag(t, in.flags.morphOuterJSON)
}

func (in genreInput) populate(out *segmentSummary, includeTransport bool) {
	st := in.stats
	semi := int(st.Freq[';'])
	in.track(ragel.TrackRaw, st.BytesTotal, semi, semi+int(st.Freq[','])+int(st.Freq['{']), int(st.Freq[' ']), st.HighBytes, st.HighBytes == 0 || st.ValidUTF8, out)
	if !st.HasDecoded || st.NormLen == 0 || !includeTransport && st.URLEncBytes < 3 {
		return
	}
	var dec segmentSummary
	in.decoded(&dec)
	if includeTransport {
		out.outerJSON = out.outerJSON || in.outerJSON(ragel.TrackDecoded)
	}
	out.minJSSignal = max(out.minJSSignal, dec.minJSSignal)
	out.sourceCodeSignal = max(out.sourceCodeSignal, dec.sourceCodeSignal)
	out.docArticleSignal = max(out.docArticleSignal, dec.docArticleSignal)
	out.proseSignal = max(out.proseSignal, dec.proseSignal)
	out.unfencedProseByte = max(out.unfencedProseByte, dec.unfencedProseByte)
}

func (in genreInput) decoded(out *segmentSummary) {
	st := in.stats
	c := st.NormPrefix
	in.track(ragel.TrackDecoded, st.NormLen, int(c[0]), int(c[1]), int(c[2]), int(c[3]), c[3] == 0 || st.NormValidUTF8, out)
}

func (in genreInput) track(
	tk ragel.TrackKind,
	width int,
	semis int,
	semiCommaBase int,
	spaces int,
	highUTF8 int,
	validUTF8 bool,
	out *segmentSummary,
) {
	sl := in.slots
	jsModuleHdr := int(in.actions.Slot(tk, sl.jsModuleHdr))
	jsIdioms := int(in.actions.Slot(tk, sl.jsIdioms))
	js0xRefs := int(in.actions.Slot(tk, sl.js0xRefs))
	srcDecls := int(in.actions.Slot(tk, sl.srcDecls))
	srcKeywords := int(in.actions.Slot(tk, sl.srcKeywords))
	mdMarkers := int(in.actions.Slot(tk, sl.mdMarkers))
	htmlBlocks := int(in.actions.Slot(tk, sl.htmlBlocks))
	proseWords := int(in.actions.Slot(tk, sl.proseWords))
	semiComma := semiCommaBase + int(in.actions.Slot(tk, sl.semiCommaExtra))
	fenceToggles := in.actions.FenceTransitions(tk)

	outerJSON := in.outerJSON(tk)
	if tk == ragel.TrackRaw {
		out.outerJSON = outerJSON
	}
	if !outerJSON {
		mWrap := clamp01(float64(jsModuleHdr) * 0.75)
		m0x := clamp01(float64(js0xRefs) * 0.35)
		jsCat := float32(jsModuleHdr) + float32(jsIdioms)*0.6 + float32(js0xRefs)*0.4
		if mWrap >= 0.5 || m0x >= 0.7 ||
			(semis >= 1 && ((jsIdioms >= 1 && semiComma >= 5) || (jsCat >= 2.4 && semiComma >= 4))) ||
			(jsIdioms >= 2 && semiComma >= 8) {
			idiomD := clamp01(float64(jsIdioms) / 2.5)
			sig := clamp01(float64(maxF32(mWrap, maxF32(idiomD, m0x)))*0.65 + math.Min(0.45, float64(jsCat)*0.08))
			if sig < 0.52 && width >= 400 && jsIdioms >= 3 && semiComma >= 12 {
				sig = 0.52
			}
			out.minJSSignal = sig
		}

		srcD := clamp01(float64(srcDecls)*0.65 + float64(srcKeywords)*0.38)
		if srcD >= 0.38 {
			out.sourceCodeSignal = clamp01(float64(srcD)*0.80 + math.Min(0.28, float64(jsCat)*0.05))
		}
	}

	mdD := clamp01(float64(mdMarkers)*0.40 + float64(fenceToggles)*0.55)
	htmlD := clamp01(float64(htmlBlocks) * 0.38)
	out.docArticleSignal = maxF32(mdD, htmlD)
	score, prose := proseSignals(proseWords, spaces, highUTF8)
	out.proseSignal = score

	if validUTF8 && out.minJSSignal < 0.45 && out.sourceCodeSignal < 0.45 && prose {
		out.unfencedProseByte = width
	}
}

// A valid text track can carry prose evidence from its high bytes alone,
// even if the word observer did not match any of its dictionary entries.
func proseSignals(words, spaces, highUTF8 int) (score float32, prose bool) {
	score = clamp01(float64(words)*0.34 + float64(highUTF8)*0.015)
	return score, highUTF8 >= 12 || score >= 0.33 && spaces >= 4
}

func (in genreInput) active(hasDec bool) bool {
	sl := in.slots
	check := func(tr ragel.TrackKind) bool {
		return in.actions.Slot(tr, sl.jsModuleHdr) > 0 || in.actions.Slot(tr, sl.jsIdioms) > 0 ||
			in.actions.Slot(tr, sl.js0xRefs) > 0 || in.actions.Slot(tr, sl.srcDecls) > 0 ||
			in.actions.Slot(tr, sl.srcKeywords) > 0 || in.actions.Slot(tr, sl.mdMarkers) > 0 ||
			in.actions.Slot(tr, sl.htmlBlocks) > 0 || in.actions.FenceTransitions(tr) >= 2
	}
	return check(ragel.TrackRaw) || hasDec && check(ragel.TrackDecoded)
}
