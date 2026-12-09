package secvec

import (
	"errors"
	"math"
	"sort"
)

// Sample represents a labeled training vector of dimension 64, 128, or 256.
// For backward compatibility, setting Vec (64d) without VecSlice is supported.
type Sample struct {
	Vec            PVec      `json:"vec"`
	VecSlice       []float32 `json:"vec_slice,omitempty"`
	Label          string    `json:"label"`
	Meta           ClassMeta `json:"meta,omitempty"`
	IsHardNegative bool      `json:"is_hard_negative,omitempty"`
	GroupKey       string    `json:"group_key,omitempty"` // Template/family ID for leak-free Train/Holdout split
}

// NewPayloadSample embeds a raw payload string as a 64d Sample (v1 compatible).
func NewPayloadSample(label, payload string) Sample {
	v := EmbedPayloadString(payload)
	return Sample{
		Vec:      v,
		VecSlice: v[:],
		Label:    label,
		Meta:     LookupClassMeta(label),
	}
}

// NewPayloadSample2x embeds a raw payload string into a 128d PVec2x Sample.
func NewPayloadSample2x(label, payload string, hardNeg bool) Sample {
	p2 := EmbedPayload2xString(payload)
	return Sample{
		Vec:            p2.ToPVec(),
		VecSlice:       p2[:],
		Label:          label,
		Meta:           LookupClassMeta(label),
		IsHardNegative: hardNeg,
	}
}

// NewSampleSlice wraps a dynamic vector slice (len 64, 128, or 256) as a Sample.
func NewSampleSlice(label string, vec []float32, hardNeg bool) Sample {
	cp := append([]float32(nil), vec...)
	var v64 PVec
	copy(v64[:], cp[:minInt(len(cp), DimPVec)])
	return Sample{
		Vec:            v64,
		VecSlice:       cp,
		Label:          label,
		Meta:           LookupClassMeta(label),
		IsHardNegative: hardNeg,
	}
}

func (s *Sample) adaptedVector(D int) []float32 {
	out := make([]float32, D)
	if len(s.VecSlice) > 0 {
		copy(out, s.VecSlice[:minInt(len(s.VecSlice), D)])
	} else {
		copy(out, s.Vec[:minInt(DimPVec, D)])
	}
	return out
}

// TrainConfig controls pure-Go supervised training of a dynamic-dimension secvec Model.
type TrainConfig struct {
	Space               SpaceKind
	InputDim            int     // 64, 128, or 256 (0 = auto-detect from samples, default 64)
	HiddenDim           int     // MLP hidden units (default 64 for 64d/128d, 96 for 256d)
	Epochs              int     // Mini-batch AdamW epochs (default 60)
	BatchSize           int     // Mini-batch size (default 32)
	LearningRate        float64 // Initial AdamW learning rate (default 0.015)
	WeightDecay         float64 // L2 weight decay (default 1.5e-4)
	LabelSmoothing      float64 // Cross-entropy label smoothing (default 0.015)
	FocalGamma          float64 // Hard-example Focal Loss gamma (default 1.5)
	HardNegBoost        float64 // Extra gradient multiplier on benign false-positives / hard negatives (default 2.2)
	MatryoshkaWeight    float64 // Prefix subspace regularization weight for 128d/256d models (default 0.30)
	PrototypesPerClass  int     // Max adaptive sub-cluster quality centers per class (default 12 for Payload, 6 for Flow/Wire)
	ProtoMergeCosSim    float32 // Intra-class self-aggregation cosine merge threshold (default 0.945; <0 disables merge)
	ProtoSplitMinCos    float32 // Auto-split cluster when intra-cluster mean cosine < threshold (default 0.80; <0 disables split)
	ProtoMinClusterSize int     // Min samples per quality center before absorbing outliers into nearest sibling (default 3)
	OODMinSim           float32 // Cosine similarity floor for OOD flag (default 0.48)
	Seed                uint64  // Deterministic PRNG seed (default 20261207)
}

// DefaultTrainConfig returns balanced defaults for rapid pure-Go CPU training.
func DefaultTrainConfig(space SpaceKind) TrainConfig {
	dim := DimPVec
	matW := 0.30
	maxProtos := 12
	switch space {
	case SpaceFlow:
		dim = DimPVec2x
		matW = 0.0 // HTTP protocol features live in [88..127]
		maxProtos = 6
	case SpaceWire:
		dim = DimPVec4x
		matW = 0.0 // Transport/TLS/Session features live in [128..255]
		maxProtos = 6
	}
	return TrainConfig{
		Space:               space,
		InputDim:            dim,
		HiddenDim:           64,
		Epochs:              60,
		BatchSize:           32,
		LearningRate:        0.015,
		WeightDecay:         1.5e-4,
		LabelSmoothing:      0.015,
		FocalGamma:          1.5,
		HardNegBoost:        2.2,
		MatryoshkaWeight:    matW,
		PrototypesPerClass:  maxProtos,
		ProtoMergeCosSim:    0.945,
		ProtoSplitMinCos:    0.90,
		ProtoMinClusterSize: 3,
		OODMinSim:           0.46,
		Seed:                20261207,
	}
}

type splitMix64 struct {
	state uint64
}

func (r *splitMix64) next() uint64 {
	r.state += 0x9e3779b97f4a7c15
	z := r.state
	z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9
	z = (z ^ (z >> 27)) * 0x94d049bb133111eb
	return z ^ (z >> 31)
}

func (r *splitMix64) float64() float64 {
	return float64(r.next()>>11) * (1.0 / (1 << 53))
}

func (r *splitMix64) normFloat64() float64 {
	u1 := r.float64()
	if u1 < 1e-12 {
		u1 = 1e-12
	}
	u2 := r.float64()
	return math.Sqrt(-2.0*math.Log(u1)) * math.Cos(2.0*math.Pi*u2)
}

func (r *splitMix64) shuffle(idx []int) {
	for i := len(idx) - 1; i > 0; i-- {
		j := int(r.next() % uint64(i+1))
		idx[i], idx[j] = idx[j], idx[i]
	}
}

// Train fits a dynamic-dimension (64/128/256) hybrid Multi-Prototype + Matryoshka 2-Layer MLP
// Model with Hard-Negative Focal Loss and temperature calibration in pure Go CPU.
func Train(samples []Sample, cfg TrainConfig) (*Model, error) {
	if len(samples) == 0 {
		return nil, errors.New("secvec: cannot train on empty sample slice")
	}
	if cfg.Space == 0 {
		cfg.Space = SpacePayload
	}
	if cfg.InputDim == 0 {
		maxLen := DimPVec
		for i := range samples {
			if len(samples[i].VecSlice) > maxLen {
				maxLen = len(samples[i].VecSlice)
			}
		}
		if ValidInputDim(maxLen) {
			cfg.InputDim = maxLen
		} else {
			cfg.InputDim = DimPVec
		}
	}
	if !ValidInputDim(cfg.InputDim) {
		return nil, errors.New("secvec: TrainConfig.InputDim must be 64, 128, or 256")
	}
	if cfg.Epochs <= 0 {
		cfg.Epochs = 60
	}
	if cfg.BatchSize <= 0 {
		cfg.BatchSize = 32
	}
	if cfg.LearningRate <= 0 {
		cfg.LearningRate = 0.015
	}
	if cfg.FocalGamma < 0 {
		cfg.FocalGamma = 0
	}
	if cfg.HardNegBoost <= 0 {
		cfg.HardNegBoost = 2.0
	}
	if cfg.PrototypesPerClass <= 0 {
		if cfg.Space == SpacePayload {
			cfg.PrototypesPerClass = 12
		} else {
			cfg.PrototypesPerClass = 6
		}
	}
	if cfg.ProtoMergeCosSim == 0 {
		cfg.ProtoMergeCosSim = 0.945
	}
	if cfg.ProtoSplitMinCos == 0 {
		cfg.ProtoSplitMinCos = 0.90
	}
	if cfg.ProtoMinClusterSize <= 0 {
		cfg.ProtoMinClusterSize = 3
	}
	if cfg.OODMinSim <= 0 {
		cfg.OODMinSim = 0.46
	}
	if cfg.Seed == 0 {
		cfg.Seed = 20261207
	}
	D := cfg.InputDim

	// 1. Group adapted vectors by class
	byLabel := make(map[string][][]float32)
	metaMap := make(map[string]ClassMeta)
	for i := range samples {
		s := &samples[i]
		if s.Label == "" {
			continue
		}
		byLabel[s.Label] = append(byLabel[s.Label], s.adaptedVector(D))
		if _, exists := metaMap[s.Label]; !exists {
			if s.Meta.Name != "" {
				metaMap[s.Label] = EnrichClassMeta(s.Meta)
			} else {
				metaMap[s.Label] = LookupClassMeta(s.Label)
			}
		}
	}
	if len(byLabel) < 2 {
		return nil, errors.New("secvec: training requires at least 2 distinct classes")
	}

	labels := make([]string, 0, len(byLabel))
	for l := range byLabel {
		labels = append(labels, l)
	}
	sort.Strings(labels)
	numC := len(labels)
	labelToID := make(map[string]int, numC)
	isAttackClass := make([]bool, numC)
	for i, l := range labels {
		labelToID[l] = i
		isAttackClass[i] = metaMap[l].IsAttack
	}

	// 2. Tier-local Fisher discriminative weights (normalized per 64d block!)
	fw := computeTierLocalFisherWeights(labels, byLabel, D, cfg.Space)

	// 3. Adaptive Self-Aggregating Multi-Centroid Spherical K-Means++ per class:
	//    auto-splits wide multimodal sub-families, absorbs outlier micro-clusters,
	//    and self-aggregates redundant sibling centroids whose cosine >= ProtoMergeCosSim!
	classes := make([]ClassEntry, numC)
	for ci, l := range labels {
		vecs := byLabel[l]
		maxK := cfg.PrototypesPerClass
		if len(vecs) < maxK*3 {
			maxK = len(vecs) / 3
			if maxK < 1 {
				maxK = 1
			}
		}
		protos := buildAdaptivePrototypesSlice(vecs, D, maxK, cfg.ProtoSplitMinCos, cfg.ProtoMergeCosSim, cfg.ProtoMinClusterSize, cfg.Seed+uint64(ci*97))
		classes[ci] = ClassEntry{
			Meta:       metaMap[l],
			Prototypes: protos,
			TrainedMLP: cfg.HiddenDim > 0,
		}
	}

	protoTemp := float32(0.11)
	if numC > 25 {
		protoTemp = float32(0.11 * math.Log(14.0) / math.Log(float64(numC)))
	}
	m := &Model{
		Version:        "2.0",
		Space:          cfg.Space,
		InputDim:       D,
		Classes:        classes,
		FeatureWeights: fw,
		OODMinSim:      cfg.OODMinSim,
		ProtoTemp:      protoTemp,
		MLPTemp:        1.0,
	}

	// 4. Train Matryoshka + Hard-Negative Focal MLP & calibrate temperature
	if cfg.HiddenDim > 0 {
		mlp, optTemp := trainMatryoshkaFocalMLP(samples, labelToID, isAttackClass, numC, cfg)
		m.MLP = mlp
		m.MLPTemp = optTemp
	}
	m.refreshProtoNormCache()
	return m, nil
}

func computeTierLocalFisherWeights(labels []string, byLabel map[string][][]float32, D int, space SpaceKind) []float32 {
	globalMean := make([]float64, D)
	totalN := 0
	unitCache := make(map[string][][]float32, len(labels))

	for _, l := range labels {
		raws := byLabel[l]
		units := make([][]float32, len(raws))
		for i, rv := range raws {
			u := make([]float32, D)
			TierUnitInto(u, rv)
			units[i] = u
			for d := 0; d < D; d++ {
				globalMean[d] += float64(u[d])
			}
			totalN++
		}
		unitCache[l] = units
	}
	if totalN == 0 {
		fw := make([]float32, D)
		for i := range fw {
			fw[i] = 1
		}
		return fw
	}
	for d := 0; d < D; d++ {
		globalMean[d] /= float64(totalN)
	}

	between := make([]float64, D)
	within := make([]float64, D)
	for _, l := range labels {
		units := unitCache[l]
		if len(units) == 0 {
			continue
		}
		cMean := make([]float64, D)
		for _, u := range units {
			for d := 0; d < D; d++ {
				cMean[d] += float64(u[d])
			}
		}
		invC := 1.0 / float64(len(units))
		for d := 0; d < D; d++ {
			cMean[d] *= invC
			diff := cMean[d] - globalMean[d]
			between[d] += float64(len(units)) * diff * diff
		}
		for _, u := range units {
			for d := 0; d < D; d++ {
				diff := float64(u[d]) - cMean[d]
				within[d] += diff * diff
			}
		}
	}

	fw := make([]float32, D)
	// Normalize Fisher weights independently within each 64d tier block to preserve tier balance!
	for base := 0; base+64 <= D; base += 64 {
		var rawW [64]float64
		var sumW float64
		for off := 0; off < 64; off++ {
			d := base + off
			ratio := (between[d] + 1e-3) / (within[d] + 0.05*float64(totalN))
			w := 0.55 + math.Sqrt(ratio)
			if w > 2.6 {
				w = 2.6
			}
			rawW[off] = w
			sumW += w
		}
		meanW := sumW / 64.0
		for off := 0; off < 64; off++ {
			fw[base+off] = float32(rawW[off] / meanW)
		}
	}
	// Apply domain subspace focus for Payload, Flow (HTTP [88..119]), and Wire (Transport & High-Freq Attacker [128..183])
	switch space {
	case SpacePayload:
		for d := 0; d < D; d++ {
			if d >= Dim2xHasHTTPCtx {
				fw[d] = 0
				continue
			}
			switch allDimSpecs[d].Kind {
			case InterpWhiteBox:
				fw[d] *= 1.20
			case InterpGreyBox:
				fw[d] *= 0.90
			default:
				fw[d] *= 0.60
			}
		}
	case SpaceFlow:
		for d := 0; d < D; d++ {
			switch {
			case d >= 88 && d <= 119:
				fw[d] *= 1.85
			case (d >= 24 && d <= 39) || (d >= 64 && d <= 87):
				fw[d] *= 1.05
			default:
				fw[d] *= 0.15
			}
		}
	case SpaceWire:
		for d := 0; d < D; d++ {
			switch {
			case d >= 128 && d <= 183:
				fw[d] *= 1.75
			case d >= 184 && d <= 191:
				fw[d] *= 0.85
			case allDimSpecs[d].Kind == InterpOpaque:
				fw[d] *= 0.20
			default:
				fw[d] *= 0.75
			}
		}
	}
	return fw
}

func unitBlockCosine(a, b []float32) float32 {
	var dot, na, nb float64
	n := minInt(len(a), len(b))
	for i := 0; i < n; i++ {
		av, bv := float64(a[i]), float64(b[i])
		dot += av * bv
		na += av * av
		nb += bv * bv
	}
	if na < 1e-12 || nb < 1e-12 {
		return 0
	}
	return float32(dot / math.Sqrt(na*nb))
}

func buildClassPrototypesSlice(rawVecs [][]float32, D, k int, seed uint64) []Prototype {
	return buildAdaptivePrototypesSlice(rawVecs, D, k, 0.80, 0.945, 2, seed)
}

// buildAdaptivePrototypesSlice discovers multimodal intra-class quality centers via:
//  1. Spherical K-Means++ initialization + Lloyd refinement;
//  2. Adaptive auto-splitting of high-dispersion clusters (mean cosine < splitMinCos) up to maxK;
//  3. Outlier micro-cluster absorption (< minClusterSize) into the nearest sibling center;
//  4. Greedy self-aggregation (exact member-recomputed merging of sibling centers with cosine >= mergeCosSim).
func buildAdaptivePrototypesSlice(rawVecs [][]float32, D, maxK int, splitMinCos, mergeCosSim float32, minClusterSize int, seed uint64) []Prototype {
	n := len(rawVecs)
	units := make([][]float32, n)
	for i := range rawVecs {
		u := make([]float32, D)
		TierUnitInto(u, rawVecs[i])
		units[i] = u
	}
	if maxK <= 1 || n <= 2 {
		return []Prototype{makeSinglePrototypeSlice(rawVecs, units, D)}
	}
	if maxK > n {
		maxK = n
	}

	// Start with an initial seed budget scaled smoothly to class size, then let split/merge adapt k organically.
	initK := int(math.Sqrt(float64(n) / 5.0))
	if initK < 2 {
		initK = 2
	}
	if initK > maxK {
		initK = maxK
	}
	if splitMinCos < 0 {
		// If auto-split is explicitly disabled, seed directly at maxK.
		initK = maxK
	}

	rng := splitMix64{state: seed}
	centers := make([][]float32, 0, maxK)
	centers = append(centers, append([]float32(nil), units[int(rng.next()%uint64(n))]...))

	minDist := make([]float64, n)
	for i := range minDist {
		minDist[i] = 4.0
	}
	for c := 1; c < initK; c++ {
		var sumD float64
		prevCenter := centers[c-1]
		for i := 0; i < n; i++ {
			d := 1.0 - float64(unitBlockCosine(units[i], prevCenter))
			if d < 0 {
				d = 0
			}
			if d < minDist[i] {
				minDist[i] = d
			}
			sumD += minDist[i]
		}
		if sumD <= 1e-9 {
			break
		}
		target := rng.float64() * sumD
		var acc float64
		chosen := n - 1
		for i := 0; i < n; i++ {
			acc += minDist[i]
			if acc >= target {
				chosen = i
				break
			}
		}
		centers = append(centers, append([]float32(nil), units[chosen]...))
	}

	assign := make([]int, n)
	assignSim := make([]float32, n)
	runLloyd := func(maxIter int) {
		k := len(centers)
		for iter := 0; iter < maxIter; iter++ {
			changed := false
			for i := 0; i < n; i++ {
				bestC := 0
				bestSim := float32(-2.0)
				for c := 0; c < k; c++ {
					sim := unitBlockCosine(units[i], centers[c])
					if sim > bestSim {
						bestSim = sim
						bestC = c
					}
				}
				assignSim[i] = bestSim
				if assign[i] != bestC {
					assign[i] = bestC
					changed = true
				}
			}
			if !changed && iter > 0 {
				break
			}
			for c := 0; c < k; c++ {
				sum := make([]float32, D)
				cnt := 0
				for i := 0; i < n; i++ {
					if assign[i] == c {
						ui := units[i]
						for d := 0; d < D; d++ {
							sum[d] += ui[d]
						}
						cnt++
					}
				}
				if cnt > 0 {
					normalizeByBlock64InPlace(sum)
					centers[c] = sum
				}
			}
		}
	}

	runLloyd(12)

	// Phase 1: Adaptive Auto-Split for wide multimodal clusters (up to maxK)
	minSplitCount := minClusterSize * 2
	if minSplitCount < 8 {
		minSplitCount = 8
	}
	if splitMinCos > 0 {
		for len(centers) < maxK {
			k := len(centers)
			cnts := make([]int, k)
			sumSims := make([]float64, k)
			worstSim := make([]float32, k)
			worstIdx := make([]int, k)
			for c := 0; c < k; c++ {
				worstSim[c] = 2.0
				worstIdx[c] = -1
			}
			for i := 0; i < n; i++ {
				c := assign[i]
				cnts[c]++
				s := assignSim[i]
				sumSims[c] += float64(s)
				if s < worstSim[c] {
					worstSim[c] = s
					worstIdx[c] = i
				}
			}
			splitC := -1
			bestSplitNeed := 0.0
			for c := 0; c < k; c++ {
				if cnts[c] < minSplitCount || worstIdx[c] < 0 {
					continue
				}
				meanSim := sumSims[c] / float64(cnts[c])
				need := 0.0
				if meanSim < float64(splitMinCos) {
					need = float64(splitMinCos) - meanSim
				}
				if worstGap := float64(splitMinCos) - 0.02 - float64(worstSim[c]); worstGap > need {
					need = worstGap
				}
				if need > bestSplitNeed {
					bestSplitNeed = need
					splitC = c
				}
			}
			if splitC < 0 {
				break
			}
			// Spawn a new quality center at the farthest outlier of the widest cluster
			centers = append(centers, append([]float32(nil), units[worstIdx[splitC]]...))
			runLloyd(6)
		}
	}

	// Build initial member index buckets per surviving non-empty cluster
	buckets := make([][]int, 0, len(centers))
	for c := 0; c < len(centers); c++ {
		var idxs []int
		for i := 0; i < n; i++ {
			if assign[i] == c {
				idxs = append(idxs, i)
			}
		}
		if len(idxs) > 0 {
			buckets = append(buckets, idxs)
		}
	}
	if len(buckets) == 0 {
		return []Prototype{makeSinglePrototypeSlice(rawVecs, units, D)}
	}

	buildFromBucket := func(idxs []int) Prototype {
		subRaw := make([][]float32, len(idxs))
		subUnit := make([][]float32, len(idxs))
		for j, idx := range idxs {
			subRaw[j] = rawVecs[idx]
			subUnit[j] = units[idx]
		}
		return makeSinglePrototypeSlice(subRaw, subUnit, D)
	}

	protos := make([]Prototype, len(buckets))
	for i, b := range buckets {
		protos[i] = buildFromBucket(b)
	}

	// Phase 2: Noise / micro-cluster absorption into nearest sibling quality center
	effMinSize := minClusterSize
	if n < 24 {
		effMinSize = 1
	}
	if effMinSize > 1 {
		for len(protos) > 1 {
			smallIdx := -1
			smallCnt := effMinSize
			for i := range protos {
				if protos[i].Count < smallCnt {
					smallCnt = protos[i].Count
					smallIdx = i
				}
			}
			if smallIdx < 0 {
				break
			}
			bestSib := -1
			bestSim := float32(-2.0)
			for j := range protos {
				if j == smallIdx {
					continue
				}
				sim := unitBlockCosine(protos[smallIdx].UnitCenter, protos[j].UnitCenter)
				if sim > bestSim {
					bestSim = sim
					bestSib = j
				}
			}
			if bestSib < 0 {
				break
			}
			buckets[bestSib] = append(buckets[bestSib], buckets[smallIdx]...)
			protos[bestSib] = buildFromBucket(buckets[bestSib])
			buckets = append(buckets[:smallIdx], buckets[smallIdx+1:]...)
			protos = append(protos[:smallIdx], protos[smallIdx+1:]...)
		}
	}

	// Phase 3: Greedy Self-Aggregation — automatically merge redundant sibling quality centers
	// whose pairwise block-cosine >= mergeCosSim, recomputing exact merged centroid & P95 radius!
	if mergeCosSim > 0 && mergeCosSim < 1.0 {
		for len(protos) > 1 {
			bestA, bestB := -1, -1
			bestSim := mergeCosSim
			for a := 0; a < len(protos); a++ {
				for b := a + 1; b < len(protos); b++ {
					sim := unitBlockCosine(protos[a].UnitCenter, protos[b].UnitCenter)
					if sim >= bestSim {
						bestSim = sim
						bestA, bestB = a, b
					}
				}
			}
			if bestA < 0 {
				break
			}
			buckets[bestA] = append(buckets[bestA], buckets[bestB]...)
			protos[bestA] = buildFromBucket(buckets[bestA])
			buckets = append(buckets[:bestB], buckets[bestB+1:]...)
			protos = append(protos[:bestB], protos[bestB+1:]...)
		}
	}

	// Sort surviving quality centers by density (Count descending) for deterministic order & cache locality.
	sort.Slice(protos, func(i, j int) bool {
		if protos[i].Count != protos[j].Count {
			return protos[i].Count > protos[j].Count
		}
		return protos[i].RadiusP95 < protos[j].RadiusP95
	})
	return protos
}

// mergePrototypesOnline greedily self-aggregates a slice of Prototype structs in-place (without raw samples)
// whenever two sibling quality centers have pairwise cosine >= mergeCosSim. Returns compacted slice and merge count.
func mergePrototypesOnline(protos []Prototype, mergeCosSim float32) ([]Prototype, int) {
	if len(protos) <= 1 || mergeCosSim <= 0 || mergeCosSim >= 1.0 {
		return protos, 0
	}
	out := make([]Prototype, len(protos))
	copy(out, protos)
	merges := 0
	for len(out) > 1 {
		bestA, bestB := -1, -1
		bestSim := mergeCosSim
		for a := 0; a < len(out); a++ {
			for b := a + 1; b < len(out); b++ {
				sim := unitBlockCosine(out[a].UnitCenter, out[b].UnitCenter)
				if sim >= bestSim {
					bestSim = sim
					bestA, bestB = a, b
				}
			}
		}
		if bestA < 0 {
			break
		}
		pA, pB := out[bestA], out[bestB]
		cA := pA.Count
		if cA <= 0 {
			cA = 1
		}
		cB := pB.Count
		if cB <= 0 {
			cB = 1
		}
		wA, wB := float32(cA), float32(cB)
		invW := 1.0 / (wA + wB)
		D := minInt(len(pA.UnitCenter), len(pB.UnitCenter))
		mergedUnit := make([]float32, D)
		mergedRaw := make([]float32, D)
		for d := 0; d < D; d++ {
			mergedUnit[d] = wA*pA.UnitCenter[d] + wB*pB.UnitCenter[d]
			if d < len(pA.RawMean) && d < len(pB.RawMean) {
				mergedRaw[d] = (wA*pA.RawMean[d] + wB*pB.RawMean[d]) * invW
			}
		}
		normalizeByBlock64InPlace(mergedUnit)
		rad := pA.RadiusP95
		if pB.RadiusP95 > rad {
			rad = pB.RadiusP95
		}
		rad += (1.0 - bestSim) * 0.5
		if rad < 0.05 {
			rad = 0.05
		}
		out[bestA] = Prototype{
			UnitCenter: mergedUnit,
			RawMean:    mergedRaw,
			RadiusP95:  rad,
			Count:      cA + cB,
		}
		out = append(out[:bestB], out[bestB+1:]...)
		merges++
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].RadiusP95 < out[j].RadiusP95
	})
	return out, merges
}

func makeSinglePrototypeSlice(rawVecs, unitVecs [][]float32, D int) Prototype {
	n := len(rawVecs)
	sumU := make([]float32, D)
	sumR := make([]float32, D)
	for i := 0; i < n; i++ {
		for d := 0; d < D; d++ {
			sumU[d] += unitVecs[i][d]
			sumR[d] += rawVecs[i][d]
		}
	}
	normalizeByBlock64InPlace(sumU)
	invN := float32(1.0 / float64(n))
	for d := 0; d < D; d++ {
		sumR[d] *= invN
	}

	ones := make([]float32, D)
	for i := range ones {
		ones[i] = 1.0
	}
	dists := make([]float32, n)
	for i := 0; i < n; i++ {
		d := 1.0 - WeightedActiveCosine(unitVecs[i], sumU, ones)
		if d < 0 {
			d = 0
		}
		dists[i] = d
	}
	sort.Slice(dists, func(i, j int) bool { return dists[i] < dists[j] })
	p95Idx := int(float64(n-1) * 0.95)
	rad := dists[p95Idx]
	if rad < 0.05 {
		rad = 0.05
	}
	return Prototype{
		UnitCenter: sumU,
		RawMean:    sumR,
		RadiusP95:  rad,
		Count:      n,
	}
}

func normalizeByBlock64InPlace(v []float32) {
	for base := 0; base+64 <= len(v); base += 64 {
		var sq float64
		for off := 0; off < 64; off++ {
			x := float64(v[base+off])
			sq += x * x
		}
		if sq > 1e-12 {
			inv := float32(1.0 / math.Sqrt(sq))
			for off := 0; off < 64; off++ {
				v[base+off] *= inv
			}
		}
	}
}

func trainMatryoshkaFocalMLP(samples []Sample, labelToID map[string]int, isAttackClass []bool, numC int, cfg TrainConfig) (*mlpWeights, float32) {
	D := cfg.InputDim
	H := cfg.HiddenDim
	rng := splitMix64{state: cfg.Seed ^ 0x55aa55aa}

	inputs := make([][]float32, 0, len(samples))
	nzIdx := make([][]int, 0, len(samples))
	nzVal := make([][]float64, 0, len(samples))
	targets := make([]int, 0, len(samples))
	hardNegFlags := make([]bool, 0, len(samples))
	classCounts := make([]int, numC)

	for i := range samples {
		s := &samples[i]
		cid, ok := labelToID[s.Label]
		if !ok {
			continue
		}
		rv := s.adaptedVector(D)
		uv := make([]float32, D)
		TierUnitInto(uv, rv)
		xv := make([]float32, D)
		prepareMLPInputInto(xv, rv, uv, cfg.Space)

		var idxBuf []int
		var valBuf []float64
		for d := 0; d < D; d++ {
			if xv[d] != 0 {
				idxBuf = append(idxBuf, d)
				valBuf = append(valBuf, float64(xv[d]))
			}
		}

		inputs = append(inputs, xv)
		nzIdx = append(nzIdx, idxBuf)
		nzVal = append(nzVal, valBuf)
		targets = append(targets, cid)
		hardNegFlags = append(hardNegFlags, s.IsHardNegative)
		classCounts[cid]++
	}
	N := len(inputs)

	classW := make([]float64, numC)
	var sumCW float64
	for c := 0; c < numC; c++ {
		if classCounts[c] > 0 {
			classW[c] = 1.0 / math.Pow(float64(classCounts[c]), 0.78)
			sumCW += classW[c]
		}
	}
	meanCW := sumCW / float64(numC)
	for c := 0; c < numC; c++ {
		if meanCW > 0 {
			w := classW[c] / meanCW
			if w < 0.25 {
				w = 0.25
			} else if w > 3.5 {
				w = 3.5
			}
			classW[c] = w
		} else {
			classW[c] = 1.0
		}
	}

	w1 := make([]float64, H*D)
	b1 := make([]float64, H)
	w2 := make([]float64, numC*H)
	b2 := make([]float64, numC)

	scale1 := math.Sqrt(2.0 / float64(D))
	for i := range w1 {
		w1[i] = rng.normFloat64() * scale1
	}
	scale2 := math.Sqrt(2.0 / float64(H))
	for i := range w2 {
		w2[i] = rng.normFloat64() * scale2
	}

	mW1, vW1 := make([]float64, len(w1)), make([]float64, len(w1))
	mB1, vB1 := make([]float64, len(b1)), make([]float64, len(b1))
	mW2, vW2 := make([]float64, len(w2)), make([]float64, len(w2))
	mB2, vB2 := make([]float64, len(b2)), make([]float64, len(b2))

	gW1 := make([]float64, len(w1))
	gB1 := make([]float64, len(b1))
	gW2 := make([]float64, len(w2))
	gB2 := make([]float64, len(b2))

	order := make([]int, N)
	for i := range order {
		order[i] = i
	}

	const beta1, beta2, eps = 0.9, 0.999, 1e-8
	step := 0
	smooth := cfg.LabelSmoothing
	offSmooth := smooth / float64(numC)
	onSmooth := (1.0 - smooth) + offSmooth
	gamma := cfg.FocalGamma

	hidden := make([]float64, H)
	logits := make([]float64, numC)
	probs := make([]float64, numC)
	dLogits := make([]float64, numC)

	// accumSampleGrad runs exact sparse-accelerated forward + Focal/Hard-Negative backward over prefix [0..activeD)
	accumSampleGrad := func(sIdx int, y int, isHardNeg bool, activeD int, lossScale float64) {
		idxs := nzIdx[sIdx]
		vals := nzVal[sIdx]
		nzEnd := len(idxs)
		if activeD < D {
			for nzEnd > 0 && idxs[nzEnd-1] >= activeD {
				nzEnd--
			}
		}
		for h := 0; h < H; h++ {
			s := b1[h]
			row := w1[h*D : (h+1)*D]
			for k := 0; k < nzEnd; k++ {
				s += row[idxs[k]] * vals[k]
			}
			if s > 0 {
				hidden[h] = s
			} else {
				hidden[h] = 0
			}
		}
		maxL := -1e30
		for c := 0; c < numC; c++ {
			s := b2[c]
			row := w2[c*H : (c+1)*H]
			for h := 0; h < H; h++ {
				s += row[h] * hidden[h]
			}
			logits[c] = s
			if s > maxL {
				maxL = s
			}
		}
		var sumExp float64
		for c := 0; c < numC; c++ {
			e := math.Exp(logits[c] - maxL)
			probs[c] = e
			sumExp += e
		}
		var atkProb float64
		for c := 0; c < numC; c++ {
			probs[c] /= sumExp
			if isAttackClass[c] {
				atkProb += probs[c]
			}
		}

		// Focal modulator + Hard-Negative Benign False-Positive booster
		py := probs[y]
		focal := 1.0
		if gamma > 0 {
			focal = math.Pow(math.Max(1.0-py, 0.02), gamma) * 1.6
		}
		hnMult := 1.0
		if !isAttackClass[y] {
			if isHardNeg {
				hnMult += 0.65
			}
			if atkProb > 0.12 {
				hnMult += cfg.HardNegBoost * atkProb
			}
		}
		sampleWeight := classW[y] * focal * hnMult * lossScale

		for c := 0; c < numC; c++ {
			targetP := offSmooth
			if c == y {
				targetP = onSmooth
			}
			dLogits[c] = (probs[c] - targetP) * sampleWeight
		}
		// Direct WAF False-Positive Barrier Loss: penalize total attack probability mass on benign samples
		// without distorting benign-vs-benign sub-anchor boundaries!
		if !isAttackClass[y] && activeD >= DimPVec2x && atkProb > 0.04 && cfg.HardNegBoost > 0 {
			fpScale := cfg.HardNegBoost * 0.68 * classW[y] * lossScale
			if isHardNeg {
				fpScale *= 1.45
			}
			for c := 0; c < numC; c++ {
				if isAttackClass[c] {
					dLogits[c] += probs[c] * (1.0 - atkProb) * fpScale
				} else {
					dLogits[c] -= probs[c] * atkProb * fpScale
				}
			}
		}

		for c := 0; c < numC; c++ {
			dl := dLogits[c]
			gB2[c] += dl
			rowG := gW2[c*H : (c+1)*H]
			for h := 0; h < H; h++ {
				rowG[h] += dl * hidden[h]
			}
		}
		for h := 0; h < H; h++ {
			if hidden[h] <= 0 {
				continue
			}
			var dh float64
			for c := 0; c < numC; c++ {
				dh += dLogits[c] * w2[c*H+h]
			}
			gB1[h] += dh
			rowG := gW1[h*D : (h+1)*D]
			for k := 0; k < nzEnd; k++ {
				rowG[idxs[k]] += dh * vals[k]
			}
		}
	}

	matW := cfg.MatryoshkaWeight
	if D == DimPVec {
		matW = 0
	}

	for ep := 0; ep < cfg.Epochs; ep++ {
		rng.shuffle(order)
		cosFactor := 0.5 * (1.0 + math.Cos(math.Pi*float64(ep)/float64(cfg.Epochs)))
		lr := cfg.LearningRate * (0.05 + 0.95*cosFactor)

		for start := 0; start < N; {
			end := start + cfg.BatchSize
			// Merge small tail remainders (< half batch) into final batch so Adam RMS never amplifies tiny-batch noise
			if end > N || (N-end) < cfg.BatchSize/2 {
				end = N
			}
			bsz := float64(end - start)
			clear(gW1)
			clear(gB1)
			clear(gW2)
			clear(gB2)

			for bi := start; bi < end; bi++ {
				idx := order[bi]
				y := targets[idx]
				hn := hardNegFlags[idx]

				if matW > 0 {
					accumSampleGrad(idx, y, hn, D, 1.0-matW*0.5)
					// Matryoshka Subspace Regularization: keep 64d / 128d prefixes sharp,
					// damping hard-negatives at 64d where Tier-2 [76..81] suppressors are absent!
					subD := DimPVec
					if D == DimPVec4x && (bi&1 == 1) {
						subD = DimPVec2x
					}
					if len(nzIdx[idx]) > 0 && nzIdx[idx][0] < subD {
						subScale := matW
						if hn && subD == DimPVec {
							subScale = matW * 0.25
						}
						accumSampleGrad(idx, y, false, subD, subScale)
					}
				} else {
					accumSampleGrad(idx, y, hn, D, 1.0)
				}
			}
			start = end

			step++
			invB := 1.0 / bsz
			bc1 := 1.0 - math.Pow(beta1, float64(step))
			bc2 := 1.0 - math.Pow(beta2, float64(step))

			if cfg.Space == SpacePayload {
				for h := 0; h < H; h++ {
					off := h * D
					for d := 0; d < D; d++ {
						if d >= Dim2xHasHTTPCtx || allDimSpecs[d].Kind == InterpOpaque {
							w1[off+d] = 0
							continue
						}
						wd := cfg.WeightDecay
						idx := off + d
						grad := gW1[idx] * invB
						mW1[idx] = beta1*mW1[idx] + (1.0-beta1)*grad
						vW1[idx] = beta2*vW1[idx] + (1.0-beta2)*grad*grad
						mHat := mW1[idx] / bc1
						vHat := vW1[idx] / bc2
						w1[idx] = w1[idx]*(1.0-lr*wd) - lr*mHat/(math.Sqrt(vHat)+eps)
					}
				}
			} else {
				adamWUpdate(w1, gW1, mW1, vW1, invB, lr, cfg.WeightDecay, beta1, beta2, bc1, bc2, eps)
			}
			adamWUpdate(b1, gB1, mB1, vB1, invB, lr, 0, beta1, beta2, bc1, bc2, eps)
			adamWUpdate(w2, gW2, mW2, vW2, invB, lr, cfg.WeightDecay, beta1, beta2, bc1, bc2, eps)
			adamWUpdate(b2, gB2, mB2, vB2, invB, lr, 0, beta1, beta2, bc1, bc2, eps)
		}
	}

	out := &mlpWeights{
		InputDim:   D,
		HiddenDim:  H,
		OutClasses: numC,
		W1:         make([]float32, len(w1)),
		B1:         make([]float32, len(b1)),
		W2:         make([]float32, len(w2)),
		B2:         make([]float32, len(b2)),
	}
	for i, v := range w1 {
		out.W1[i] = float32(v)
	}
	for i, v := range b1 {
		out.B1[i] = float32(v)
	}
	for i, v := range w2 {
		out.W2[i] = float32(v)
	}
	for i, v := range b2 {
		out.B2[i] = float32(v)
	}

	optTemp := calibrateTemperature(out, inputs, targets)
	return out, optTemp
}

// calibrateTemperature performs a fast 1D grid search over T in [0.65, 1.60] to minimize NLL.
func calibrateTemperature(mlp *mlpWeights, inputs [][]float32, targets []int) float32 {
	D, H, C := mlp.InputDim, mlp.HiddenDim, mlp.OutClasses
	step := 1
	if len(inputs) > 512 {
		step = len(inputs) / 512
	}
	rawLogits := make([][]float64, 0, 512)
	ys := make([]int, 0, 512)
	hidden := make([]float32, H)

	for i := 0; i < len(inputs); i += step {
		x := inputs[i]
		clear(hidden)
		for h := 0; h < H; h++ {
			s := mlp.B1[h]
			row := mlp.W1[h*D : (h+1)*D]
			for d := 0; d < D; d++ {
				s += row[d] * x[d]
			}
			if s > 0 {
				hidden[h] = s
			}
		}
		lg := make([]float64, C)
		for c := 0; c < C; c++ {
			s := mlp.B2[c]
			row := mlp.W2[c*H : (c+1)*H]
			for h := 0; h < H; h++ {
				s += row[h] * hidden[h]
			}
			lg[c] = float64(s)
		}
		rawLogits = append(rawLogits, lg)
		ys = append(ys, targets[i])
	}

	bestT := 1.0
	bestNLL := 1e30
	for _, candT := range []float64{0.65, 0.80, 0.90, 1.00, 1.15, 1.30, 1.50} {
		invT := 1.0 / candT
		var nll float64
		for i, lg := range rawLogits {
			maxL := -1e30
			for _, v := range lg {
				if v*invT > maxL {
					maxL = v * invT
				}
			}
			var sumExp float64
			for _, v := range lg {
				sumExp += math.Exp(v*invT - maxL)
			}
			logProb := (lg[ys[i]]*invT - maxL) - math.Log(sumExp)
			nll -= logProb
		}
		if nll < bestNLL {
			bestNLL = nll
			bestT = candT
		}
	}
	return float32(bestT)
}

func adamWUpdate(p, g, m, v []float64, invB, lr, wd, beta1, beta2, bc1, bc2, eps float64) {
	for i := range p {
		grad := g[i] * invB
		m[i] = beta1*m[i] + (1.0-beta1)*grad
		v[i] = beta2*v[i] + (1.0-beta2)*grad*grad
		mHat := m[i] / bc1
		vHat := v[i] / bc2
		p[i] = p[i]*(1.0-lr*wd) - lr*mHat/(math.Sqrt(vHat)+eps)
	}
}
