package triage

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"sort"

	"github.com/yaklang/minirehs/morpheme"
	"github.com/yaklang/secvec"
)

type indexedCorpusEntry struct {
	id          string
	label       string
	isAttack    bool
	isHardNeg   bool
	groupKey    string
	payloadHash string
	raw         []byte
	excerpt     string
	atomRibbon  string
	atomKinds   []morpheme.AtomKind
	semVec      morpheme.Semantic128
	semNorm     float64
	pvec2x      secvec.PVec2x
	pvec2xNorm  float64
}

// ReferenceCorpusIndex indexes strictly authorized training samples for fast offline
// minimal-difference positive/negative contrast retrieval (Direction 3).
//
// Governance invariant: ReferenceCorpusIndex MUST ONLY be constructed from authorized
// training splits (e.g. BuildAuthorizedMorphemeTrainingSamples().trainSet) and NEVER
// from holdout or evaluation_only corpora.
type ReferenceCorpusIndex struct {
	entries    []indexedCorpusEntry
	groupKeys  map[string]struct{}
	payloadSHA map[string]struct{}
}

// BuildAuthorizedReferenceIndex constructs the reference index strictly from SecVec's
// template-isolated authorized training split (0 holdout/evaluation leakage).
func BuildAuthorizedReferenceIndex() *ReferenceCorpusIndex {
	trainSet, _ := secvec.BuildAuthorizedMorphemeTrainingSamples()
	return NewReferenceIndexFromSamples(trainSet)
}

// NewReferenceIndexFromSamples indexes the provided authorized samples.
func NewReferenceIndexFromSamples(samples []secvec.AuthorizedMorphemeSample) *ReferenceCorpusIndex {
	idx := &ReferenceCorpusIndex{
		entries:    make([]indexedCorpusEntry, 0, len(samples)),
		groupKeys:  make(map[string]struct{}, len(samples)),
		payloadSHA: make(map[string]struct{}, len(samples)),
	}
	ws := morpheme.NewWorkspace()
	cfg := morpheme.DefaultConfig()

	for i, s := range samples {
		ws.Scan(s.Payload, cfg)
		sv := ws.ProjectVector()
		pv := secvec.EmbedPayload2x(s.Payload)

		atoms := ws.EffectiveAtomsForCheck()
		kinds := make([]morpheme.AtomKind, 0, minInt(len(atoms), 24))
		for k := 0; k < len(atoms) && k < 24; k++ {
			kinds = append(kinds, atoms[k].Kind)
		}
		sum := sha256.Sum256(s.Payload)
		shaHex := hex.EncodeToString(sum[:16])
		if s.GroupKey != "" {
			idx.groupKeys[s.GroupKey] = struct{}{}
		}
		idx.payloadSHA[shaHex] = struct{}{}

		idx.entries = append(idx.entries, indexedCorpusEntry{
			id:          fmt.Sprintf("train-%04d", i),
			label:       s.Label,
			isAttack:    s.IsAttack,
			isHardNeg:   s.IsHardNegative,
			groupKey:    s.GroupKey,
			payloadHash: shaHex,
			raw:         s.Payload,
			excerpt:     safeExcerpt(s.Payload, 0, len(s.Payload), 80),
			atomRibbon:  formatAtomRibbon(atoms, s.Payload, 10),
			atomKinds:   kinds,
			semVec:      sv,
			semNorm:     sliceNorm(sv[:]),
			pvec2x:      pv,
			pvec2xNorm:  sliceNorm(pv[:]),
		})
	}
	return idx
}

// Size returns the number of indexed authorized reference samples.
func (idx *ReferenceCorpusIndex) Size() int {
	if idx == nil {
		return 0
	}
	return len(idx.entries)
}

// VerifyDisjointFromHoldout verifies that zero GroupKeys and zero identical raw payloads
// leak between the reference index and an evaluation holdout slice.
func (idx *ReferenceCorpusIndex) VerifyDisjointFromHoldout(holdout []secvec.AuthorizedMorphemeSample) (groupOverlaps, byteOverlaps int) {
	if idx == nil {
		return 0, 0
	}
	for _, h := range holdout {
		if h.GroupKey != "" {
			if _, exists := idx.groupKeys[h.GroupKey]; exists {
				groupOverlaps++
			}
		}
		sum := sha256.Sum256(h.Payload)
		shaHex := hex.EncodeToString(sum[:16])
		if _, exists := idx.payloadSHA[shaHex]; exists {
			byteOverlaps++
		}
	}
	return groupOverlaps, byteOverlaps
}

// RetrieveContrastiveNeighbors finds the closest minimal-difference opposite-class sample,
// the closest same-class sample, and counts how many opposite-class samples sit within
// Semantic128 cosine similarity >= 0.90 (collision / regression density).
func (idx *ReferenceCorpusIndex) RetrieveContrastiveNeighbors(
	raw []byte,
	targetIsAttack bool,
	semVec morpheme.Semantic128,
	pvec secvec.PVec2x,
	atomKinds []morpheme.AtomKind,
) (nearestOpp *CorpusMatch, nearestSame *CorpusMatch, oppWithin090 int, oppEntry *indexedCorpusEntry, sameEntry *indexedCorpusEntry) {
	if idx == nil || len(idx.entries) == 0 {
		return nil, nil, 0, nil, nil
	}
	qSemNorm := sliceNorm(semVec[:])
	qPVNorm := sliceNorm(pvec[:])
	sum := sha256.Sum256(raw)
	qHash := hex.EncodeToString(sum[:16])

	bestOppScore := -1.0
	bestSameScore := -1.0
	var bestOppIdx = -1
	var bestSameIdx = -1

	for i := range idx.entries {
		e := &idx.entries[i]
		// Skip exact self match when diagnosing an exploratory sample
		if e.payloadHash == qHash {
			continue
		}
		cosSem := cosineWithNorms(semVec[:], e.semVec[:], qSemNorm, e.semNorm)
		cosPV := cosineWithNorms(pvec[:], e.pvec2x[:], qPVNorm, e.pvec2xNorm)
		tokSim := atomSequenceSimilarity(atomKinds, e.atomKinds)
		lenSim := lengthSimilarity(len(raw), len(e.raw))

		// Hybrid minimal-difference score: balances structural vector proximity, lexical surface proximity,
		// and token-sequence edit similarity so the retrieved twin has minimal structural delta.
		hybrid := 0.45*cosSem + 0.30*cosPV + 0.15*tokSim + 0.10*lenSim

		if e.isAttack != targetIsAttack {
			if cosSem >= 0.90 {
				oppWithin090++
			}
			if hybrid > bestOppScore {
				bestOppScore = hybrid
				bestOppIdx = i
			}
		} else {
			if hybrid > bestSameScore {
				bestSameScore = hybrid
				bestSameIdx = i
			}
		}
	}

	if bestOppIdx >= 0 {
		e := &idx.entries[bestOppIdx]
		oppEntry = e
		nearestOpp = &CorpusMatch{
			ID:             e.id,
			Label:          e.label,
			IsAttack:       e.isAttack,
			GroupKey:       e.groupKey,
			Excerpt:        e.excerpt,
			AtomRibbon:     e.atomRibbon,
			HybridSim:      bestOppScore,
			Semantic128Cos: cosineWithNorms(semVec[:], e.semVec[:], qSemNorm, e.semNorm),
			PVec2xCos:      cosineWithNorms(pvec[:], e.pvec2x[:], qPVNorm, e.pvec2xNorm),
			TokenEditSim:   atomSequenceSimilarity(atomKinds, e.atomKinds),
		}
	}
	if bestSameIdx >= 0 {
		e := &idx.entries[bestSameIdx]
		sameEntry = e
		nearestSame = &CorpusMatch{
			ID:             e.id,
			Label:          e.label,
			IsAttack:       e.isAttack,
			GroupKey:       e.groupKey,
			Excerpt:        e.excerpt,
			AtomRibbon:     e.atomRibbon,
			HybridSim:      bestSameScore,
			Semantic128Cos: cosineWithNorms(semVec[:], e.semVec[:], qSemNorm, e.semNorm),
			PVec2xCos:      cosineWithNorms(pvec[:], e.pvec2x[:], qPVNorm, e.pvec2xNorm),
			TokenEditSim:   atomSequenceSimilarity(atomKinds, e.atomKinds),
		}
	}
	return nearestOpp, nearestSame, oppWithin090, oppEntry, sameEntry
}

// BuildAutoContrastDiagnosis constructs the complete minimal-difference contrast report
// explaining Missing, Conflicting, Separating, and Non-Discriminative features (Direction 3).
func BuildAutoContrastDiagnosis(
	raw []byte,
	targetIsAttack bool,
	inputRibbon string,
	semVec morpheme.Semantic128,
	pvec secvec.PVec2x,
	nearestOpp *CorpusMatch,
	nearestSame *CorpusMatch,
	oppWithin090 int,
	oppEntry *indexedCorpusEntry,
	sameEntry *indexedCorpusEntry,
) *ContrastDiagnosis {
	if nearestOpp == nil || oppEntry == nil {
		return nil
	}
	cosSem64 := cosineSimSlice(semVec[:64], oppEntry.semVec[:64])
	cd := &ContrastDiagnosis{
		Source:                   "auto_authorized_corpus",
		ContrastExcerpt:          nearestOpp.Excerpt,
		ContrastAtomRibbon:       nearestOpp.AtomRibbon,
		InputAtomRibbon:          inputRibbon,
		LegacyPVec2xCosineSim:    nearestOpp.PVec2xCos,
		Semantic64CosineSim:      cosSem64,
		Semantic128CosineSim:     nearestOpp.Semantic128Cos,
		SeparableInPVec2x:        nearestOpp.PVec2xCos < 0.88,
		SeparableInSemantic128:   nearestOpp.Semantic128Cos < 0.90,
		NearestOpposite:          nearestOpp,
		NearestSameClass:         nearestSame,
		OppositeDensityWithin090: oppWithin090,
	}

	mNames := morpheme.FeatureNames128()

	// 1. Separating & Non-Discriminative features vs NearestOpposite (focus white-box [0..79] in Semantic128 + white-box PVec2x)
	for d := 0; d < 80; d++ {
		va := semVec[d]
		vb := oppEntry.semVec[d]
		diff := float32(math.Abs(float64(va - vb)))
		if diff >= 0.08 {
			cd.TopSeparatingCoords = append(cd.TopSeparatingCoords, FeatureDelta{
				Space:       "Semantic128",
				Dim:         d,
				Name:        mNames[d],
				InputVal:    va,
				ContrastVal: vb,
				AbsDiff:     diff,
				Role:        "separating",
			})
		} else if va >= 0.18 && vb >= 0.18 && diff <= 0.06 {
			cd.NonDiscriminativeFeatures = append(cd.NonDiscriminativeFeatures, FeatureDelta{
				Space:       "Semantic128",
				Dim:         d,
				Name:        mNames[d],
				InputVal:    va,
				ContrastVal: vb,
				AbsDiff:     diff,
				Role:        "non_discriminative",
			})
		}
	}

	// 2. Missing features: strongly active in NearestSameClass anchor, absent/weak in Input
	if sameEntry != nil {
		for d := 0; d < 80; d++ {
			va := semVec[d]
			vs := sameEntry.semVec[d]
			if vs >= 0.22 && va <= 0.05 {
				cd.MissingFeatures = append(cd.MissingFeatures, FeatureDelta{
					Space:       "Semantic128",
					Dim:         d,
					Name:        mNames[d],
					InputVal:    va,
					ContrastVal: vs,
					AbsDiff:     vs - va,
					Role:        "missing",
				})
			}
		}
		for d := 0; d < secvec.DimPVec2x; d++ {
			nm, _, isWB := secvec.PVec2xDimSpecName(d)
			if !isWB {
				continue
			}
			va := pvec[d]
			vs := sameEntry.pvec2x[d]
			if vs >= 0.28 && va <= 0.05 {
				cd.MissingFeatures = append(cd.MissingFeatures, FeatureDelta{
					Space:       "PVec2x",
					Dim:         d,
					Name:        nm,
					InputVal:    va,
					ContrastVal: vs,
					AbsDiff:     vs - va,
					Role:        "missing",
				})
			}
		}
	}

	// 3. Conflicting features: active in Input AND pushing toward the opposite class!
	//    - If targetIsAttack (FN): benign suppressors / prose / clean_struct active in Input
	//    - If !targetIsAttack (FP): attack primitives / breakout fragments active in Input
	if targetIsAttack {
		checkBenignPullers := []struct {
			space string
			dim   int
			name  string
			val   float32
			opp   float32
		}{
			{"Semantic128", morpheme.DimLangProseDoc, mNames[morpheme.DimLangProseDoc], semVec[morpheme.DimLangProseDoc], oppEntry.semVec[morpheme.DimLangProseDoc]},
			{"Semantic128", morpheme.DimDocMarkdownFence, mNames[morpheme.DimDocMarkdownFence], semVec[morpheme.DimDocMarkdownFence], oppEntry.semVec[morpheme.DimDocMarkdownFence]},
			{"Semantic128", morpheme.DimCJKProseRatio, mNames[morpheme.DimCJKProseRatio], semVec[morpheme.DimCJKProseRatio], oppEntry.semVec[morpheme.DimCJKProseRatio]},
			{"PVec2x", 6, "natural_text_like", pvec[6], oppEntry.pvec2x[6]},
			{"PVec2x", 76, "suppress_prose", pvec[76], oppEntry.pvec2x[76]},
			{"PVec2x", 81, "suppress_clean_struct", pvec[81], oppEntry.pvec2x[81]},
		}
		for _, c := range checkBenignPullers {
			if c.val >= 0.25 {
				cd.ConflictingFeatures = append(cd.ConflictingFeatures, FeatureDelta{
					Space:       c.space,
					Dim:         c.dim,
					Name:        c.name,
					InputVal:    c.val,
					ContrastVal: c.opp,
					AbsDiff:     float32(math.Abs(float64(c.val - c.opp))),
					Role:        "conflicting_benign_suppressor",
				})
			}
		}
	} else {
		// FP: check attack primitives [24..39, 64..75] in PVec2x and breakout/island dims in Semantic128
		for d := 24; d < 40; d++ {
			if pvec[d] >= 0.18 {
				nm, _, _ := secvec.PVec2xDimSpecName(d)
				cd.ConflictingFeatures = append(cd.ConflictingFeatures, FeatureDelta{
					Space:       "PVec2x",
					Dim:         d,
					Name:        nm,
					InputVal:    pvec[d],
					ContrastVal: oppEntry.pvec2x[d],
					AbsDiff:     float32(math.Abs(float64(pvec[d] - oppEntry.pvec2x[d]))),
					Role:        "conflicting_attack_primitive",
				})
			}
		}
		for _, d := range []int{48, 50, 52, 53, 56, 60} {
			if semVec[d] >= 0.18 {
				cd.ConflictingFeatures = append(cd.ConflictingFeatures, FeatureDelta{
					Space:       "Semantic128",
					Dim:         d,
					Name:        mNames[d],
					InputVal:    semVec[d],
					ContrastVal: oppEntry.semVec[d],
					AbsDiff:     float32(math.Abs(float64(semVec[d] - oppEntry.semVec[d]))),
					Role:        "conflicting_breakout_signal",
				})
			}
		}
	}

	sortFeatureDeltas(cd.TopSeparatingCoords, 8, true)
	sortFeatureDeltas(cd.MissingFeatures, 6, true)
	sortFeatureDeltas(cd.ConflictingFeatures, 6, false)
	sortFeatureDeltas(cd.NonDiscriminativeFeatures, 6, false)
	if len(cd.TopSeparatingCoords) > 8 {
		cd.TopSeparatingCoords = cd.TopSeparatingCoords[:8]
	}
	if len(cd.MissingFeatures) > 6 {
		cd.MissingFeatures = cd.MissingFeatures[:6]
	}
	if len(cd.ConflictingFeatures) > 6 {
		cd.ConflictingFeatures = cd.ConflictingFeatures[:6]
	}
	if len(cd.NonDiscriminativeFeatures) > 6 {
		cd.NonDiscriminativeFeatures = cd.NonDiscriminativeFeatures[:6]
	}
	return cd
}

func sortFeatureDeltas(list []FeatureDelta, _ int, byDiff bool) {
	sort.Slice(list, func(i, j int) bool {
		if byDiff {
			return list[i].AbsDiff > list[j].AbsDiff
		}
		return list[i].InputVal > list[j].InputVal
	})
}

func sliceNorm(a []float32) float64 {
	var s float64
	for _, v := range a {
		fv := float64(v)
		s += fv * fv
	}
	return math.Sqrt(s)
}

func cosineWithNorms(a, b []float32, na, nb float64) float64 {
	if na < 1e-12 && nb < 1e-12 {
		return 1.0
	}
	if na < 1e-12 || nb < 1e-12 {
		return 0.0
	}
	n := minInt(len(a), len(b))
	var dot float64
	for i := 0; i < n; i++ {
		dot += float64(a[i]) * float64(b[i])
	}
	return dot / (na * nb)
}

// atomSequenceSimilarity computes normalized LCS/edit similarity in [0, 1] over bounded atom kind sequences.
func atomSequenceSimilarity(a, b []morpheme.AtomKind) float64 {
	if len(a) == 0 && len(b) == 0 {
		return 1.0
	}
	if len(a) == 0 || len(b) == 0 {
		return 0.0
	}
	var dp [25][25]int
	na := minInt(len(a), 24)
	nb := minInt(len(b), 24)
	for i := 1; i <= na; i++ {
		for j := 1; j <= nb; j++ {
			if a[i-1] == b[j-1] {
				dp[i][j] = dp[i-1][j-1] + 1
			} else if dp[i-1][j] >= dp[i][j-1] {
				dp[i][j] = dp[i-1][j]
			} else {
				dp[i][j] = dp[i][j-1]
			}
		}
	}
	maxLen := na
	if nb > maxLen {
		maxLen = nb
	}
	return float64(dp[na][nb]) / float64(maxLen)
}

func lengthSimilarity(la, lb int) float64 {
	if la == lb {
		return 1.0
	}
	mn, mx := la, lb
	if mn > mx {
		mn, mx = mx, mn
	}
	if mx <= 0 {
		return 1.0
	}
	return float64(mn) / float64(mx)
}
