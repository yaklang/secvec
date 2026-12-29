package secvec

import (
	_ "embed"
	"errors"
	"math/bits"
	"sync"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/featureplan"
)

// ContentViews describes a single region. Raw keeps its original vector
// semantics. Normalized describes the decoder's canonical bytes, including
// ASCII folding. It is absent for scalar shortcuts, unchanged inputs,
// empty outputs and incomplete regions. Neither view confers trust.
type ContentViews struct {
	Raw                     ContentProfile
	Normalized              NormalizedContentVector
	NormalizedBytes, Layers int
	// Incomplete describes this region's extraction or decode budget.
	// Always consult the detector for request-wide coverage.
	Incomplete bool
}

// NormalizedContentVector holds byte proportions, lexical observations,
// punctuation presence and alphabet diversity from the decoded lane.
// Index zero is positive exactly when the vector is available.
type NormalizedContentVector [40]float32

// These are source column identities for training. Ratios use bytes,
// and columns 26..37 carry presence, not frequency.
var normalizedColumns = featureplan.NormalizedColumns

//go:embed assets/content_normalized.svc
var normalizedWeights []byte

var normalizedModel = sync.OnceValues(func() (*contentModel, error) {
	return decodeContentLayout(normalizedWeights, "SVCNM001", normalizedColumns[:])
})

// Scores classifies only this view. Keep the raw scores separate when
// comparing interpretations of an encoded field.
func (v *NormalizedContentVector) Scores() (ContentScores, error) {
	if v == nil || !(v[0] > 0) {
		return ContentScores{}, errors.New("secvec: empty normalized content vector")
	}
	for _, x := range v {
		if !(x >= 0 && x <= 1.001) {
			return ContentScores{}, errors.New("secvec: invalid normalized content coordinate")
		}
	}
	m, err := normalizedModel()
	if err != nil {
		return ContentScores{}, err
	}
	return m.predict(v[:], nil), nil
}

func describeViews(e *payloadRulesEngine, sc *ragel.Scratch, limit int, mode ContentMode) ContentViews {
	p := ContentViews{Raw: describeContent(e, sc, limit, mode)}
	p.captureNormalized(e, sc, limit)
	return p
}

func describeViewsOutput(e *payloadRulesEngine, out ragel.RegionOutput, st *ragel.StreamStats, limit int, mode ContentMode) ContentViews {
	p := ContentViews{Raw: describeContentOutput(e, out, st, limit, mode)}
	p.captureNormalizedWithFacts(e, out.Actions(), st, limit)
	return p
}

// No histogram, byte slice or decoder state is retained.
func (p *ContentViews) captureNormalized(e *payloadRulesEngine, sc *ragel.Scratch, limit int) {
	p.captureNormalizedWithFacts(e, sc.Actions(), &sc.Stats, limit)
}

func (p *ContentViews) captureNormalizedWithFacts(e *payloadRulesEngine, acts ragel.ActionFacts, s *ragel.StreamStats, limit int) {
	if p.beginNormalized(s, limit) {
		p.Normalized = projectNormalizedWithFacts(e, s, acts)
	}
}

func (p *ContentViews) beginNormalized(s *ragel.StreamStats, limit int) bool {
	if s == nil {
		return false
	}
	p.Incomplete = s.BytesTotal > limit
	if !s.HasDecoded || p.Incomplete {
		return false
	}
	p.Layers = s.NestedLayers
	if s.NormLen == 0 {
		return false
	}
	p.NormalizedBytes = s.NormLen
	return true
}

var normalizedPresence = func() (m [11][2]uint64) {
	for i, set := range [...]string{";", ",", "=", ":", "(){}[]", "<>", "'\"\x60", "\\", ".", "#*\x60", "$|&!+-"} {
		for j := range set {
			b := set[j]
			m[i][b>>6] |= 1 << (b & 63)
		}
	}
	return
}()

var normalizedSymbols = func() (m [2]uint64) {
	for b := byte('!'); b <= '~'; b++ {
		if !isASCIIAlphaByte(b) && !jsonDigit(b) {
			m[b>>6] |= 1 << (b & 63)
		}
	}
	return
}()

func projectNormalized(e *payloadRulesEngine, sc *ragel.Scratch) NormalizedContentVector {
	return projectNormalizedWithFacts(e, &sc.Stats, sc.Actions())
}

func projectNormalizedWithFacts(e *payloadRulesEngine, s *ragel.StreamStats, acts ragel.ActionFacts) (v NormalizedContentVector) {
	var lex [16]float32
	contentLexical(&lex, &e.slots, &e.flags, acts, ragel.TrackDecoded)
	return projectNormalizedCounts(s, &lex)
}

func projectNormalizedCounts(s *ragel.StreamStats, lex *[16]float32) (v NormalizedContentVector) {
	n := s.NormLen
	inv := 1 / float32(n)
	v[0] = float32(contentLog(n+1) / 32)
	v[1] = contentBit(s.NormValidUTF8)
	v[2] = float32(s.NormAlphas) * inv
	v[3] = float32(s.NormDigits) * inv
	v[4] = float32(s.NormSpaces) * inv
	v[5] = float32(s.NormNewlines) * inv
	copy(v[6:22], lex[:])
	v[22] = float32(s.NormSymbols) * inv
	v[23] = float32(s.NormSlashes) * inv
	v[24] = float32(s.NormHighBytes) * inv
	v[25] = float32(s.NormVowels) / float32(max(1, s.NormAlphas))
	m := s.NormByteMask
	for i, mask := range normalizedPresence {
		v[26+i] = contentBit(m[0]&mask[0]|m[1]&mask[1] != 0)
	}
	v[37] = contentBit(n > s.NormAlphas+s.NormDigits+s.NormSpaces+s.NormSymbols+s.NormHighBytes)
	v[38] = float32(bits.OnesCount64(m[0]&normalizedSymbols[0])+bits.OnesCount64(m[1]&normalizedSymbols[1])) * inv
	v[39] = float32(bits.OnesCount64(m[0])+bits.OnesCount64(m[1])+bits.OnesCount64(m[2])+bits.OnesCount64(m[3])) * inv
	return
}
