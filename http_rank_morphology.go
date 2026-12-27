//go:build minirehs_regions

package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fielddecision"
)

// A witness is a demand for evidence, never permission to ignore it.
// Bit zero distinguishes absence of a morphology projection from an
// accepted projection which still needs positional corroboration.
type projectionChoice uint16

const (
	acceptMorph projectionChoice = 1 << iota
	projectWordOnly
	rawMorphShape
	derivedMorphShape
	needRawDocument
	needDerivedDocument
	needNarrowing
	needRawClassical
	needDerivedClassical
)
const needPosition = needRawDocument | needDerivedDocument | needNarrowing | needRawClassical | needDerivedClassical

func (c projectionChoice) complete() bool { return c&(acceptMorph|needPosition) == acceptMorph }

func (c projectionChoice) project(x byteStatistics, derived uint64, cv *canonicalView, v *PVec2x, p *pendingSpectrum) {
	cv.syncFromStats(x.stats)
	if c&projectWordOnly != 0 {
		x.projectWord(v, p)
		return
	}
	x.projectText(c&rawMorphShape != 0, c&derivedMorphShape != 0, derived, cv, v, p)
}

func genreWidth(trim *ragel.TrackTrimStats) int {
	if trim.LeadWS == 0 && (trim.FirstByte == '/' || trim.FirstByte == '#' || trim.FirstByte == '<') {
		return 1500
	}
	return 640
}

func letterField(st *ragel.StreamStats, limit int) bool {
	n, m := st.BytesTotal, &st.NormByteMask
	escapes := int(st.Freq['%'])
	return m[0]&1 == 0 && st.NormValidUTF8 && st.NormHighBytes > 0 && st.NormHighBytes == st.NormLetterBytes &&
		st.NestedLayers == 1 && st.BidiMarkHits == 0 && n <= limit &&
		st.URLEncBytes == 3*escapes && n-st.NormLen == 2*escapes && m[0]&(1<<'%') == 0 && st.NormLen <= genreWidth(&st.NormTrim)
}

func knownPercentLayer(st *ragel.StreamStats, limit int) bool {
	const entities = 1<<'&' | 1<<'#'
	return st.HasDecoded && st.NormHighBytes == 0 && st.NestedLayers == 1 && st.BytesTotal <= limit &&
		st.RawByteMask[0]&entities != entities && st.BytesTotal-st.NormLen == 2*(st.URLEncBytes/3) &&
		(st.NormByteMask[0]&(1<<'%') == 0 || st.NormLen < 3)
}

// Report every possible demand, including document grammars that need
// a fixed-position witness. A negative result is conclusive on this view.
func possibleRankDocument(n, spaces int, trim *ragel.TrackTrimStats, m *[4]uint64) bool {
	return n >= 4 && intersectsRank(m, &maskRegexRuleCand) && regexDemand(n, trim, m, m) != 0 ||
		n >= 24 && intersectsRank(m, &maskCfgLogCand) && logDemand(n, spaces, trim, m, true) != 0
}
func intersectsRank(x, y *[4]uint64) bool { return x[0]&y[0]|x[1]&y[1]|x[2]&y[2]|x[3]&y[3] != 0 }

// A classical text decision and a binary envelope are independent.
// Unavailable prefix bytes and uncertain footer positions retain their
// own obligation. No negative inference from a missing anchor.
func possibleRankClassical(n int, trim *ragel.TrackTrimStats, m *[4]uint64, absent classicalPlan) bool {
	if n < 6 {
		return false
	}
	lo := trim.FirstByte
	if !printableFieldTrack(m) || trim.LeadWS == 0 && lo&15 == 8 && lo >= 0x28 && lo <= 0x78 ||
		n >= 28 && (maskHas(m, 'G') && maskHas(m, 'B') && maskHas(m, 'M') ||
			maskHas(m, '_') && (n > 32768 || maskHas(m, ':') && maskHas(m, '"') && m[0]&(0x3ff<<'0') != 0)) {
		return true
	}
	text, _ := classicalFacts(*m, n, true, absent, streamMarkerPossible(*m))
	return text != 0 || mayHaveRuntimeFactory(*m, n)
}

// resolveMorphology selects the same projection for eager and deferred
// consumers. Limits, forms and completion bits belong to one field.
func resolveMorphology(st *ragel.StreamStats, fx fielddecision.Effects, width, limit int) projectionChoice {
	if width == 0 || st.BytesTotal != width || st.HasFences || st.CommentHits != 0 || st.EvasionUnicodeHits != 0 ||
		st.HexUniEsc != 0 || st.NullBytes != 0 {
		return 0
	}
	raw, derived, ok := fx.Ranked(st.HasDecoded)
	if !ok {
		return 0
	}
	if !raw && !st.HasDecoded && st.B64Len == 0 && st.NestedLayers == 0 && st.URLEncBytes == 0 && !st.HasAnyRawByte(&nonFieldWord) {
		c := acceptMorph | projectWordOnly
		lo := st.RawTrim.FirstByte
		if width >= 6 && (width > 32768 || lo&15 == 8 && lo >= 0x28 && lo <= 0x78 ||
			width >= 28 && st.RawTrim.LastByte == 'B' && maskHas(&st.RawByteMask, 'G') && maskHas(&st.RawByteMask, 'M') ||
			maskHas(&st.RawByteMask, '.') && (fx.Raw&fielddecision.ClassicalMarkup != 0 || mayHaveRuntimeFactory(st.RawByteMask, width)) ||
			width >= 8 && lo|32 == 'a' && maskLetter(&st.RawByteMask, 'c') && maskLetter(&st.RawByteMask, 'e') && maskLetter(&st.RawByteMask, 'd')) {
			c |= needRawClassical
		}
		return c
	}
	if st.HTMLEntCount != 0 || !printableFieldTrack(&st.RawByteMask) || st.Backslashes != 0 || st.RawTrim.LastByte == '#' {
		return 0
	}
	c := acceptMorph
	if raw {
		c |= rawMorphShape
	}
	if st.HasDecoded {
		m := &st.NormByteMask
		if (st.URLEncBytes < 3 && !st.QueryPlusDecoded) || st.NormLen == 0 || st.NormTrim.LastByte == '#' ||
			m[2]|m[3]|(m[0]&1) != 0 && !letterField(st, limit) {
			return 0
		}
		if derived {
			c |= derivedMorphShape
		}
		if possibleRankDocument(st.NormLen, st.NormSpaces, &st.NormTrim, m) {
			c |= needDerivedDocument
		}
		if possibleRankClassical(st.NormLen, &st.NormTrim, m, absentEffects(fx, true, derived)) {
			c |= needDerivedClassical
		}
	}
	if possibleRankDocument(width, st.Spaces, &st.RawTrim, &st.RawByteMask) {
		c |= needRawDocument
	}
	if mayHaveGhostBits(st.RawByteMask) && !knownPercentLayer(st, limit) {
		c |= needNarrowing
	}
	if possibleRankClassical(width, &st.RawTrim, &st.RawByteMask, absentEffects(fx, false, raw)) {
		c |= needRawClassical
	}
	return c
}

// The delimiters describe an envelope only. Contents and typed policy
// remain separate obligations even with two matching boundaries.
const (
	envelopeArray uint64 = 1 << iota
	envelopeObject
)

var valueDelimiters = func() *ragel.EnvelopePlan {
	p, err := ragel.CompileEnvelopes(
		ragel.DelimiterPair{Left: '[', Right: ']', Output: envelopeArray},
		ragel.DelimiterPair{Left: '{', Right: '}', Output: envelopeObject})
	if err != nil {
		panic(err)
	}
	return p
}()

func fieldEnvelope(st *ragel.StreamStats, decoded bool) uint64 {
	if decoded {
		if !st.HasDecoded {
			return 0
		}
		return valueDelimiters.At(&st.NormTrim, st.NormLen)
	}
	return valueDelimiters.At(&st.RawTrim, st.BytesTotal)
}
