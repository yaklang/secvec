package secvec

import (
	"errors"
	"math"
	"runtime"
	"sort"
	"sync"
)

// Sample represents a labeled training vector of dimension 64, 128, or 256.
// For backward compatibility, setting Vec (64d) without VecSlice is supported.
type Sample struct {
	RawPayload     []byte    `json:"-"` // Optional source bytes for the lexical residual.
	LexicalOnly    bool      `json:"-"` // Excluded from vector prototypes/neural/trees; used in lexical & bias calibration.
	Vec            PVec      `json:"vec"`
	VecSlice       []float32 `json:"vec_slice,omitempty"`
	Label          string    `json:"label"`
	Meta           ClassMeta `json:"meta,omitempty"`
	IsHardNegative bool      `json:"is_hard_negative,omitempty"`
	GroupKey       string    `json:"group_key,omitempty"` // Template/family/site ID for leak-free split & stratified calibration
	Weight         float32   `json:"weight,omitempty"`    // Optional per-sample calibration/loss weight (<=0 defaults to 1.0)
}

// NewPayloadSample embeds a raw payload string as a 64d Sample (v1 compatible).
func NewPayloadSample(label, payload string) Sample {
	v := EmbedPayloadString(payload)
	return Sample{
		RawPayload: []byte(payload),
		Vec:        v,
		VecSlice:   v[:],
		Label:      label,
		Meta:       LookupClassMeta(label),
	}
}

// NewPayloadSample2x embeds a raw payload string into a 128d PVec2x Sample.
func NewPayloadSample2x(label, payload string, hardNeg bool) Sample {
	p2 := EmbedPayload2xString(payload)
	return Sample{
		RawPayload:     []byte(payload),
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

func (s *Sample) lossWeight() float32 {
	if s.Weight > 0 {
		return s.Weight
	}
	return 1
}

func (s *Sample) inputVector() []float32 {
	if len(s.VecSlice) > 0 {
		return s.VecSlice
	}
	return s.Vec[:]
}

func (s *Sample) adaptedVector(D int) []float32 {
	out := make([]float32, D)
	copy(out, s.inputVector())
	return out
}

// TrainConfig controls supervised training of a dynamic-dimension secvec Model.
type TrainConfig struct {
	ServerHighCapacity   bool // Wider DeepV3, depth-6 trees, 63 histogram bins and up to 128 centers/class.
	UseLogitFusion       bool // Enable uncertainty-weighted logit fusion for a new DeepV3 payload model.
	TrainLexicalResidual bool // Fit a quantized residual from samples with RawPayload.
	BoundedSuppression   bool // Enable v0.4.2 Bounded-Suppression Partial Monotonicity escape envelope on SpacePayload.
	MonotonicAttackTrees bool // Enforce exact partial monotonicity on TreeV3 symmetric leaves for I_+ escape/attack dimensions.
	CoherentCalibration  bool // Reconcile AttackProb monotonically with final IsAttack / IsOOD verdicts.

	Space               SpaceKind
	InputDim            int     // 64, 128, or 256 (0 = auto-detect from samples, default 64)
	HiddenDim           int     // Layer 1 hidden units (default 96 for V3 payload, 64 for V2 flow/wire)
	Epochs              int     // Mini-batch AdamW epochs (default 60 for V2, 24 for large V3)
	BatchSize           int     // Mini-batch size (default 32 for V2, 256 for large V3)
	LearningRate        float64 // Peak AdamW learning rate (default 0.015 for V2, 0.008 for V3)
	WeightDecay         float64 // L2 weight decay (default 1.5e-4)
	LabelSmoothing      float64 // Cross-entropy label smoothing (default 0.015)
	FocalGamma          float64 // Hard-example Focal Loss gamma (default 1.5)
	HardNegBoost        float64 // Extra gradient multiplier on benign false-positives / hard negatives (default 2.2)
	MatryoshkaWeight    float64 // Prefix subspace regularization weight for 128d/256d models (default 0.30)
	PrototypesPerClass  int     // Max adaptive sub-cluster quality centers per class (default 12 for Payload, 6 for Flow/Wire)
	ProtoMergeCosSim    float32 // Intra-class self-aggregation cosine merge threshold (default 0.945; <0 disables merge)
	ProtoSplitMinCos    float32 // Auto-split cluster when intra-cluster mean cosine < threshold (default 0.80; <0 disables split)
	ProtoMinClusterSize int     // Min samples per quality center before absorbing outliers into nearest sibling (default 3)
	OODMinSim           float32 // Cosine similarity floor for OOD flag (default 0.46)
	Seed                uint64  // Deterministic PRNG seed (default 20261207)

	// V3 Paper-Grade Deep Head hyperparameters (Low-Rank DCN-v2 Cross + 2-Layer ResSiLU + Sub-Center ArcFace + SWA + KD)
	UseDeepV3       bool    // Enable .svmodel v3 deep head (default true for SpacePayload in DefaultTrainConfig)
	CrossRank       int     // Low-rank DCN-v2 Cross rank R (default 16; <0 disables cross layer)
	Hidden2         int     // Layer 2 residual / metric embedding dim (default 64)
	SubCenters      int     // Sub-Center ArcFace prototypes per class K (default 3; <0 disables cosine head)
	CosScale        float32 // Cosine metric logit scale s (default 12.0)
	CosAlpha        float32 // Weight of cosine metric head vs linear head (default 0.35)
	ArcMargin       float32 // Sub-Center ArcFace additive angular margin m in radians (default 0.16)
	LogitAdjTau     float32 // Long-tail logit adjustment tau (default 0.30; <0 disables)
	WarmupEpochs    int     // Linear LR warmup epochs (default 2)
	SWAStartFrac    float64 // Start SWA weight averaging after this fraction of epochs (default 0.70; <0 disables)
	DistillTeachers int     // Multi-Teacher -> Single Student ensemble size (0/1 = single model; >=2 = ensemble KD)
	TeacherEpochs   int     // Optional teacher epoch count (0 = max(12, Epochs*2/3))
	DistillAlpha    float32 // KL soft-target blend weight during student training (default 0.25)
	DistillTemp     float32 // KL distillation temperature (default 2.0)

	// V3 Hybrid Oblivious GBDT + Confusion-Aware Repulsion + Large-Capacity Absorption Foundation
	UseObliviousTrees     bool                     // Enable C99 branchless symmetric decision tree residual ensemble on DeepV3 logits
	TreeCount             int                      // Symmetric trees in residual ensemble (default 56; <0 disables trees)
	TreeDepth             int                      // Symmetric depth per tree (default 5 -> 32 leaves, max 6)
	TreeShrinkage         float32                  // Newton leaf step shrinkage eta (default 0.11)
	TreeL2Reg             float32                  // Leaf L2 Hessian regularization lambda (default 14.0)
	ConfusionRepulsion    float32                  // Asymmetric repulsion scale on confusable CWE & hard-negative pairs (default 0.35; <=0 disables)
	AdaptiveMaxPrototypes int                      // Elastic per-class prototype ceiling for 80k-1M+ corpora (0 = auto 28 when N>=80k)
	AnchorTeacher         *Model                   // Optional pre-trained .svmodel v3 teacher for prior-preserving continual distillation
	WarmStartAnchor       bool                     // Initialize the distilled student from a compatible teacher at a reduced learning rate.
	AnchorWeight          float32                  // Blend weight of AnchorTeacher soft logits vs fresh DistillTeachers ensemble (default 0.35)
	LexicalProjector      LexicalResidualProjector // Optional sparse lexical hash residual capacity interface for 300k-1M+ deployments
}

// DefaultTrainConfig returns balanced defaults for rapid CPU training.
func DefaultTrainConfig(space SpaceKind) TrainConfig {
	dim := DimPVec
	matW := 0.30
	maxProtos := 12
	useV3 := false
	h1 := 64
	switch space {
	case SpacePayload:
		useV3 = true
		h1 = 96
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
		HiddenDim:           h1,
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
		UseDeepV3:           useV3,
		CrossRank:           16,
		Hidden2:             64,
		SubCenters:          3,
		CosScale:            12.0,
		CosAlpha:            0.35,
		ArcMargin:           0.16,
		LogitAdjTau:         0.30,
		WarmupEpochs:        2,
		SWAStartFrac:        0.70,
		DistillTeachers:     0,
		DistillAlpha:        0.25,
		DistillTemp:         2.0,
		UseObliviousTrees:   useV3,
		TreeCount:           56,
		TreeDepth:           5,
		TreeShrinkage:       0.11,
		TreeL2Reg:           14.0,
		ConfusionRepulsion:  0.35,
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

func (r *splitMix64) shuffle32(idx []int32) {
	for i := len(idx) - 1; i > 0; i-- {
		j := int(r.next() % uint64(i+1))
		idx[i], idx[j] = idx[j], idx[i]
	}
}

// Train fits a dynamic-dimension (64/128/256) hybrid Multi-Prototype + Neural Head
// (v3 Low-Rank DCN-v2 Cross + 2-Layer ResSiLU + Sub-Center ArcFace + SWA/KD, or v2 Matryoshka MLP)
// Model with Hard-Negative Focal Loss and temperature calibration.
func Train(samples []Sample, cfg TrainConfig) (*Model, error) {
	if len(samples) == 0 {
		return nil, errors.New("secvec: cannot train on empty sample slice")
	}
	for i := range samples {
		if !finiteFloat32(samples[i].Weight) {
			return nil, errors.New("secvec: non-finite sample weight")
		}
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
	if cfg.ServerHighCapacity {
		if cfg.HiddenDim > 0 {
			cfg.HiddenDim = max(cfg.HiddenDim, 160)
			cfg.Hidden2 = max(cfg.Hidden2, 96)
		}
		if cfg.TreeDepth >= 0 {
			cfg.TreeDepth = max(cfg.TreeDepth, 6)
		}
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
	vecSamples := make([]Sample, 0, len(samples))
	for i := range samples {
		if !samples[i].LexicalOnly {
			vecSamples = append(vecSamples, samples[i])
		}
	}
	for i := range vecSamples {
		s := &vecSamples[i]
		if s.Label == "" {
			continue
		}
		if !finiteFloat32(s.Weight) {
			return nil, errors.New("secvec: non-finite training sample weight")
		}
		av := s.adaptedVector(D)
		if cfg.BoundedSuppression && cfg.Space == SpacePayload {
			if applyBoundedSuppressionSlice(av, av, D) {
				s.VecSlice = av
				copy(s.Vec[:], av[:minInt(len(av), DimPVec)])
			}
		}
		byLabel[s.Label] = append(byLabel[s.Label], av)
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
	if numC > 64 && (cfg.UseLogitFusion || cfg.TrainLexicalResidual || cfg.LexicalProjector != nil) {
		return nil, errors.New("secvec: logit fusion supports up to 64 trained output classes")
	}
	labelToID := make(map[string]int, numC)
	isAttackClass := make([]bool, numC)
	for i, l := range labels {
		labelToID[l] = i
		isAttackClass[i] = metaMap[l].IsAttack
	}

	// 2. Tier-local Fisher discriminative weights (normalized per 64d block!)
	fw := computeTierLocalFisherWeights(labels, byLabel, D, cfg.Space)

	// 3. Adaptive Self-Aggregating Multi-Centroid Spherical K-Means++ per class (parallelized across CPU cores):
	//    auto-splits wide multimodal sub-families, absorbs outlier micro-clusters,
	//    and self-aggregates redundant sibling centroids whose cosine >= ProtoMergeCosSim!
	classes := make([]ClassEntry, numC)
	nWorkers := runtime.NumCPU()
	if nWorkers > numC {
		nWorkers = numC
	}
	if nWorkers < 1 {
		nWorkers = 1
	}
	jobs := make(chan int, numC)
	for ci := 0; ci < numC; ci++ {
		jobs <- ci
	}
	close(jobs)
	var wg sync.WaitGroup
	wg.Add(nWorkers)
	for w := 0; w < nWorkers; w++ {
		go func() {
			defer wg.Done()
			for ci := range jobs {
				l := labels[ci]
				vecs := byLabel[l]
				maxK := computeAdaptiveMaxPrototypes(len(vecs), len(vecSamples), cfg)
				protos := buildAdaptivePrototypesSlice(vecs, D, maxK, cfg.ProtoSplitMinCos, cfg.ProtoMergeCosSim, cfg.ProtoMinClusterSize, cfg.Seed+uint64(ci*97))
				if cfg.AnchorTeacher != nil && cfg.AnchorTeacher.effectiveDim() == D && (!cfg.UseLogitFusion || isAttackClass[ci]) {
					protos = mergeUncoveredAnchorPrototypes(protos, cfg.AnchorTeacher, l, maxK)
				}
				classes[ci] = ClassEntry{
					Meta:       metaMap[l],
					Prototypes: protos,
					TrainedMLP: cfg.HiddenDim > 0,
				}
			}
		}()
	}
	wg.Wait()

	protoTemp := float32(0.11)
	if numC > 25 {
		protoTemp = float32(0.11 * math.Log(14.0) / math.Log(float64(numC)))
	}
	m := &Model{
		boundedSuppression:  cfg.BoundedSuppression && cfg.Space == SpacePayload,
		coherentCalibration: cfg.CoherentCalibration,
		Version:             "2.0",
		Space:               cfg.Space,
		InputDim:            D,
		Classes:             classes,
		FeatureWeights:      fw,
		OODMinSim:           cfg.OODMinSim,
		ProtoTemp:           protoTemp,
		MLPTemp:             1.0,
	}

	// 4. Train Neural Head (v3 Paper-Grade Cross+ResSiLU+SubCenter ArcFace + Oblivious GBDT, or v2 Matryoshka MLP) & calibrate temperature
	if cfg.HiddenDim > 0 {
		if cfg.UseDeepV3 && numC <= 64 {
			v3, treeV3, optTemp := trainDeepV3(vecSamples, labels, labelToID, isAttackClass, numC, cfg)
			m.Version = "3.0"
			m.DeepV3 = v3
			m.TreeV3 = treeV3
			m.MLPTemp = optTemp
		} else {
			mlp, optTemp := trainMatryoshkaFocalMLP(vecSamples, labelToID, isAttackClass, numC, cfg)
			m.MLP = mlp
			m.MLPTemp = optTemp
		}
	}
	if cfg.TrainLexicalResidual || cfg.UseLogitFusion || cfg.LexicalProjector != nil {
		if m.DeepV3 == nil || m.Space != SpacePayload {
			return nil, errors.New("secvec: logit fusion requires a DeepV3 payload model")
		}
		m.logitFusion = true
		m.lexical = cfg.LexicalProjector
		m.dampLexical = cfg.TrainLexicalResidual || cfg.LexicalProjector != nil
		if cfg.TrainLexicalResidual {
			if cfg.LexicalProjector != nil {
				return nil, errors.New("secvec: supply a projector or train a residual")
			}
			m.refreshProtoNormCache()
			lex, err := fitLexicalResidual(m, samples, labelToID)
			if err != nil {
				return nil, err
			}
			m.lexical = lex
		}
	}
	m.refreshProtoNormCache()
	return m, nil
}

func computeTierLocalFisherWeights(labels []string, byLabel map[string][][]float32, D int, space SpaceKind) []float32 {
	globalMean := make([]float64, D)
	cMeans := make([][]float64, len(labels))
	totalN := 0
	var uBuf [DimPVec4x]float32
	u := uBuf[:D]

	// Pass 1: streaming class & global means (zero large temporary allocations even at 200K samples)
	for li, l := range labels {
		raws := byLabel[l]
		cMean := make([]float64, D)
		for _, rv := range raws {
			TierUnitInto(u, rv)
			for d := 0; d < D; d++ {
				v := float64(u[d])
				globalMean[d] += v
				cMean[d] += v
			}
			totalN++
		}
		if len(raws) > 0 {
			invC := 1.0 / float64(len(raws))
			for d := 0; d < D; d++ {
				cMean[d] *= invC
			}
		}
		cMeans[li] = cMean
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

	// Pass 2: between-class & within-class scatter
	between := make([]float64, D)
	within := make([]float64, D)
	for li, l := range labels {
		raws := byLabel[l]
		if len(raws) == 0 {
			continue
		}
		cMean := cMeans[li]
		for d := 0; d < D; d++ {
			diff := cMean[d] - globalMean[d]
			between[d] += float64(len(raws)) * diff * diff
		}
		for _, rv := range raws {
			TierUnitInto(u, rv)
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
				fw[d] *= 1.25
			case InterpGreyBox:
				fw[d] *= 0.90
			default:
				fw[d] *= 0.30 // Phase 1 discovery: damp opaque hashed sketch [48..59] to suppress lexical-noise FPs
			}
		}
	case SpaceFlow:
		for d := 0; d < D; d++ {
			switch {
			case d >= 88 && d <= 119:
				fw[d] *= 1.85
			case (d >= 24 && d <= 39) || (d >= 60 && d <= 87):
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

	// For huge classes (e.g. 200K corpus with 16K samples/class), run K-Means++ / Lloyd / Auto-Split
	// on a deterministic uniform strided view (<= 4096 vectors) then assign all n samples once!
	const maxFitN = 4096
	fitUnits := units
	if n > maxFitN {
		fitUnits = make([][]float32, maxFitN)
		for k := 0; k < maxFitN; k++ {
			fitUnits[k] = units[(k*n)/maxFitN]
		}
	}
	fitN := len(fitUnits)

	// Start with an initial seed budget scaled smoothly to class size, then let split/merge adapt k organically.
	initK := int(math.Sqrt(float64(fitN) / 5.0))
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
	centers = append(centers, append([]float32(nil), fitUnits[int(rng.next()%uint64(fitN))]...))

	minDist := make([]float64, fitN)
	for i := range minDist {
		minDist[i] = 4.0
	}
	for c := 1; c < initK; c++ {
		var sumD float64
		prevCenter := centers[c-1]
		for i := 0; i < fitN; i++ {
			d := 1.0 - float64(unitBlockCosine(fitUnits[i], prevCenter))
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
		chosen := fitN - 1
		for i := 0; i < fitN; i++ {
			acc += minDist[i]
			if acc >= target {
				chosen = i
				break
			}
		}
		centers = append(centers, append([]float32(nil), fitUnits[chosen]...))
	}

	fitAssign := make([]int, fitN)
	fitAssignSim := make([]float32, fitN)
	runLloyd := func(maxIter int) {
		k := len(centers)
		for iter := 0; iter < maxIter; iter++ {
			changed := false
			for i := 0; i < fitN; i++ {
				bestC := 0
				bestSim := float32(-2.0)
				for c := 0; c < k; c++ {
					sim := unitBlockCosine(fitUnits[i], centers[c])
					if sim > bestSim {
						bestSim = sim
						bestC = c
					}
				}
				fitAssignSim[i] = bestSim
				if fitAssign[i] != bestC {
					fitAssign[i] = bestC
					changed = true
				}
			}
			if !changed && iter > 0 {
				break
			}
			for c := 0; c < k; c++ {
				sum := make([]float32, D)
				cnt := 0
				for i := 0; i < fitN; i++ {
					if fitAssign[i] == c {
						ui := fitUnits[i]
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
			for i := 0; i < fitN; i++ {
				c := fitAssign[i]
				cnts[c]++
				s := fitAssignSim[i]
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
			centers = append(centers, append([]float32(nil), fitUnits[worstIdx[splitC]]...))
			runLloyd(6)
		}
	}

	assign := fitAssign
	if n > maxFitN {
		assign = make([]int, n)
		k := len(centers)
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
			assign[i] = bestC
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
	sampleWeights := make([]float32, 0, len(samples))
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
		sampleWeights = append(sampleWeights, s.lossWeight())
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
		sampleWeight := classW[y] * focal * hnMult * lossScale * float64(sampleWeights[sIdx])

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

// ==================== V3 Paper-Grade Deep Head Trainer (C99 -O3 Parallel + Pure-Go Fallback) ====================

func newV3TrainGrads(D, R, H1, H2, CNum, SubK int) v3TrainGrads {
	g := v3TrainGrads{
		GW1: make([]float32, H1*D),
		GB1: make([]float32, H1),
		GW2: make([]float32, H2*H1),
		GB2: make([]float32, H2),
		GW3: make([]float32, CNum*H2),
		GB3: make([]float32, CNum),
	}
	if R > 0 {
		g.GCrossV = make([]float32, R*D)
		g.GCrossU = make([]float32, D*R)
		g.GCrossB = make([]float32, D)
	}
	if SubK > 0 {
		g.GSub = make([]float32, CNum*SubK*H2)
	}
	return g
}

func clearV3Grads(g *v3TrainGrads) {
	clear(g.GCrossV)
	clear(g.GCrossU)
	clear(g.GCrossB)
	clear(g.GW1)
	clear(g.GB1)
	clear(g.GW2)
	clear(g.GB2)
	clear(g.GW3)
	clear(g.GB3)
	clear(g.GSub)
}

func addV3Grads(dst, src *v3TrainGrads) {
	for i := range dst.GCrossV {
		dst.GCrossV[i] += src.GCrossV[i]
	}
	for i := range dst.GCrossU {
		dst.GCrossU[i] += src.GCrossU[i]
	}
	for i := range dst.GCrossB {
		dst.GCrossB[i] += src.GCrossB[i]
	}
	for i := range dst.GW1 {
		dst.GW1[i] += src.GW1[i]
	}
	for i := range dst.GB1 {
		dst.GB1[i] += src.GB1[i]
	}
	for i := range dst.GW2 {
		dst.GW2[i] += src.GW2[i]
	}
	for i := range dst.GB2 {
		dst.GB2[i] += src.GB2[i]
	}
	for i := range dst.GW3 {
		dst.GW3[i] += src.GW3[i]
	}
	for i := range dst.GB3 {
		dst.GB3[i] += src.GB3[i]
	}
	for i := range dst.GSub {
		dst.GSub[i] += src.GSub[i]
	}
}

func normalizeSubCentersInPlace(sub []float32, numRows, H2 int) {
	for r := 0; r < numRows; r++ {
		row := sub[r*H2 : (r+1)*H2]
		var sq float64
		for j := 0; j < H2; j++ {
			v := float64(row[j])
			sq += v * v
		}
		if sq > 1e-12 {
			inv := float32(1.0 / math.Sqrt(sq))
			for j := 0; j < H2; j++ {
				row[j] *= inv
			}
		}
	}
}

func zeroForbiddenPayloadV3Dims(p *v3TrainParams) {
	D := p.D
	for d := 0; d < D; d++ {
		if d >= Dim2xHasHTTPCtx || allDimSpecs[d].Kind == InterpOpaque {
			for h := 0; h < p.H1; h++ {
				p.W1[h*D+d] = 0
			}
			if p.R > 0 {
				p.CrossB[d] = 0
				for r := 0; r < p.R; r++ {
					p.CrossV[r*D+d] = 0
					p.CrossU[d*p.R+r] = 0
				}
			}
		}
	}
}

func sumSqF32(s []float32) float64 {
	var acc float64
	for _, v := range s {
		fv := float64(v)
		acc += fv * fv
	}
	return acc
}

func adamWUpdateF32(p, g []float32, m, v []float64, scale, lr, wd, beta1, beta2, bc1, bc2, eps float64) {
	for i := range p {
		grad := float64(g[i]) * scale
		m[i] = beta1*m[i] + (1.0-beta1)*grad
		v[i] = beta2*v[i] + (1.0-beta2)*grad*grad
		mHat := m[i] / bc1
		vHat := v[i] / bc2
		p[i] = float32(float64(p[i])*(1.0-lr*wd) - lr*mHat/(math.Sqrt(vHat)+eps))
	}
}

func trainDeepV3(samples []Sample, labels []string, labelToID map[string]int, isAttackClass []bool, numC int, cfg TrainConfig) (*deepHeadV3, *obliviousForestV3, float32) {
	D := cfg.InputDim
	H1 := cfg.HiddenDim
	if H1 <= 0 {
		H1 = 96
	}
	if H1 > 192 {
		H1 = 192
	}
	H2 := cfg.Hidden2
	if H2 <= 0 {
		H2 = 64
	}
	if H2 > 128 {
		H2 = 128
	}
	if H2 > H1 {
		H2 = H1
	}
	R := cfg.CrossRank
	if R == 0 {
		R = 16
	} else if R < 0 {
		R = 0
	}
	if R > 32 {
		R = 32
	}
	SubK := cfg.SubCenters
	if SubK == 0 {
		SubK = 3
	} else if SubK < 0 {
		SubK = 0
	}
	cosScale := cfg.CosScale
	if cosScale <= 0 {
		cosScale = 12.0
	}
	cosAlpha := cfg.CosAlpha
	if SubK == 0 {
		cosAlpha = 0
	} else if cosAlpha <= 0 {
		cosAlpha = 0.35
	}
	arcMargin := cfg.ArcMargin
	if arcMargin < 0 || SubK == 0 {
		arcMargin = 0
	}
	logitAdjTau := cfg.LogitAdjTau
	if logitAdjTau < 0 {
		logitAdjTau = 0
	}
	warmupEpochs := cfg.WarmupEpochs
	if warmupEpochs < 0 {
		warmupEpochs = 0
	}
	swaStartFrac := cfg.SWAStartFrac
	if swaStartFrac == 0 {
		swaStartFrac = 0.70
	} else if swaStartFrac < 0 {
		swaStartFrac = 0
	}
	distillAlpha := cfg.DistillAlpha
	if distillAlpha <= 0 {
		distillAlpha = 0.25
	}
	distillTemp := cfg.DistillTemp
	if distillTemp <= 0 {
		distillTemp = 2.0
	}

	// 1. Filter valid sample indices & count class frequencies
	validIdx := make([]int, 0, len(samples))
	allTargets := make([]int32, 0, len(samples))
	sampleWeights := make([]float32, 0, len(samples))
	allHardNeg := make([]uint8, 0, len(samples))
	classCounts := make([]int, numC)
	for i := range samples {
		cid, ok := labelToID[samples[i].Label]
		if !ok {
			continue
		}
		sampleWeights = append(sampleWeights, samples[i].lossWeight())
		validIdx = append(validIdx, i)
		allTargets = append(allTargets, int32(cid))
		if samples[i].IsHardNegative {
			allHardNeg = append(allHardNeg, 1)
		} else {
			allHardNeg = append(allHardNeg, 0)
		}
		classCounts[cid]++
	}
	N := len(validIdx)
	allX := make([]float32, N*D)

	// Prepare flat contiguous MLP input matrix in parallel across CPU cores
	nPrepWorkers := runtime.NumCPU()
	if nPrepWorkers > 8 {
		nPrepWorkers = 8
	}
	if nPrepWorkers < 1 || N < 1024 {
		nPrepWorkers = 1
	}
	var prepWG sync.WaitGroup
	prepWG.Add(nPrepWorkers)
	for w := 0; w < nPrepWorkers; w++ {
		s0 := (w * N) / nPrepWorkers
		s1 := ((w + 1) * N) / nPrepWorkers
		go func(start, end int) {
			defer prepWG.Done()
			var rBuf, uBuf [DimPVec4x]float32
			rv := rBuf[:D]
			uv := uBuf[:D]
			for i := start; i < end; i++ {
				sp := &samples[validIdx[i]]
				clear(rv)
				if len(sp.VecSlice) > 0 {
					copy(rv, sp.VecSlice[:minInt(len(sp.VecSlice), D)])
				} else {
					copy(rv, sp.Vec[:minInt(DimPVec, D)])
				}
				TierUnitInto(uv, rv)
				prepareMLPInputInto(allX[i*D:(i+1)*D], rv, uv, cfg.Space)
			}
		}(s0, s1)
	}
	prepWG.Wait()

	// 2. Class weights & long-tail log-priors
	classW := make([]float32, numC)
	logPrior := make([]float32, numC)
	isAttackU8 := make([]uint8, numC)
	invPow := 0.78
	minCW, maxCW := 0.25, 3.5
	if logitAdjTau > 0 {
		// Logit Adjustment already rebalances class priors cleanly; use gentle frequency power to avoid FP amplification.
		invPow = 0.35
		minCW, maxCW = 0.55, 2.1
	}
	var sumCW float64
	for c := 0; c < numC; c++ {
		if isAttackClass[c] {
			isAttackU8[c] = 1
		}
		cnt := classCounts[c]
		if cnt > 0 {
			w := 1.0 / math.Pow(float64(cnt), invPow)
			classW[c] = float32(w)
			sumCW += w
			logPrior[c] = float32(math.Log(float64(cnt) / float64(N)))
		} else {
			logPrior[c] = float32(math.Log(1.0 / float64(N+1)))
		}
	}
	meanCW := sumCW / float64(numC)
	for c := 0; c < numC; c++ {
		if meanCW > 0 && classW[c] > 0 {
			w := float64(classW[c]) / meanCW
			if w < minCW {
				w = minCW
			} else if w > maxCW {
				w = maxCW
			}
			classW[c] = float32(w)
		} else {
			classW[c] = 1.0
		}
	}

	matW := float32(cfg.MatryoshkaWeight)
	if D == DimPVec {
		matW = 0
	}
	var confusePenalty []float32
	if cfg.ConfusionRepulsion > 0 {
		confusePenalty = buildConfusionPenaltyMatrix(labels, isAttackClass, cfg.Space, cfg.ConfusionRepulsion)
	}

	numWorkers := runtime.NumCPU()
	if numWorkers > 8 {
		numWorkers = 8
	}
	if numWorkers < 1 {
		numWorkers = 1
	}
	workerGrads := make([]v3TrainGrads, numWorkers)
	for w := 0; w < numWorkers; w++ {
		workerGrads[w] = newV3TrainGrads(D, R, H1, H2, numC, SubK)
	}

	trainSingle := func(seed uint64, epochs int, softTargets []float32) *deepHeadV3 {
		rng := splitMix64{state: seed}
		p := v3TrainParams{
			SampleWeights: sampleWeights,
			D:             D, R: R, H1: H1, H2: H2, CNum: numC, SubK: SubK,
			CosScale:       cosScale,
			CosAlpha:       cosAlpha,
			ArcMargin:      arcMargin,
			LogitAdjTau:    logitAdjTau,
			LabelSmooth:    float32(cfg.LabelSmoothing),
			FocalGamma:     float32(cfg.FocalGamma),
			HardNegBoost:   float32(cfg.HardNegBoost),
			MatWeight:      matW,
			DistillAlpha:   0,
			DistillT:       distillTemp,
			ClassW:         classW,
			LogPrior:       logPrior,
			IsAttack:       isAttackU8,
			ConfusePenalty: confusePenalty,
			W1:             make([]float32, H1*D),
			B1:             make([]float32, H1),
			W2:             make([]float32, H2*H1),
			B2:             make([]float32, H2),
			W3:             make([]float32, numC*H2),
			B3:             make([]float32, numC),
		}
		if len(softTargets) == N*numC {
			p.DistillAlpha = distillAlpha
		}
		if R > 0 {
			p.CrossV = make([]float32, R*D)
			p.CrossU = make([]float32, D*R)
			p.CrossB = make([]float32, D)
			sv := 0.08 / math.Sqrt(float64(D))
			su := 0.08 / math.Sqrt(float64(R))
			for i := range p.CrossV {
				p.CrossV[i] = float32(rng.normFloat64() * sv)
			}
			for i := range p.CrossU {
				p.CrossU[i] = float32(rng.normFloat64() * su)
			}
		}
		s1 := math.Sqrt(2.0 / float64(D))
		for i := range p.W1 {
			p.W1[i] = float32(rng.normFloat64() * s1)
		}
		s2 := math.Sqrt(1.0 / float64(H1))
		for i := range p.W2 {
			p.W2[i] = float32(rng.normFloat64() * s2)
		}
		s3 := math.Sqrt(1.0 / float64(H2))
		for i := range p.W3 {
			p.W3[i] = float32(rng.normFloat64() * s3)
		}
		if SubK > 0 {
			p.SubUnit = make([]float32, numC*SubK*H2)
			for i := range p.SubUnit {
				p.SubUnit[i] = float32(rng.normFloat64())
			}
			normalizeSubCentersInPlace(p.SubUnit, numC*SubK, H2)
		}
		warm := false
		if cfg.WarmStartAnchor && p.DistillAlpha > 0 && cfg.AnchorTeacher != nil {
			anchor := cfg.AnchorTeacher
			v := anchor.DeepV3
			warm = v != nil && v.InputDim == D && v.CrossRank == R && v.Hidden1 == H1 && v.Hidden2 == H2 && v.OutClasses == numC && v.SubCenters == SubK && len(anchor.Classes) >= numC
			if warm {
				for i, label := range labels {
					if anchor.Classes[i].Meta.Name != label {
						warm = false
						break
					}
				}
			}
			if warm {
				copy(p.CrossV, v.CrossV)
				copy(p.CrossU, v.CrossU)
				copy(p.CrossB, v.CrossB)
				copy(p.W1, v.W1)
				copy(p.B1, v.B1)
				copy(p.W2, v.W2)
				copy(p.B2, v.B2)
				copy(p.W3, v.W3)
				copy(p.B3, v.B3)
				copy(p.SubUnit, v.SubUnit)
			}
		}
		if cfg.Space == SpacePayload {
			zeroForbiddenPayloadV3Dims(&p)
		}

		// AdamW moments
		mCV, vCV := make([]float64, len(p.CrossV)), make([]float64, len(p.CrossV))
		mCU, vCU := make([]float64, len(p.CrossU)), make([]float64, len(p.CrossU))
		mCB, vCB := make([]float64, len(p.CrossB)), make([]float64, len(p.CrossB))
		mW1, vW1 := make([]float64, len(p.W1)), make([]float64, len(p.W1))
		mB1, vB1 := make([]float64, len(p.B1)), make([]float64, len(p.B1))
		mW2, vW2 := make([]float64, len(p.W2)), make([]float64, len(p.W2))
		mB2, vB2 := make([]float64, len(p.B2)), make([]float64, len(p.B2))
		mW3, vW3 := make([]float64, len(p.W3)), make([]float64, len(p.W3))
		mB3, vB3 := make([]float64, len(p.B3)), make([]float64, len(p.B3))
		mSub, vSub := make([]float64, len(p.SubUnit)), make([]float64, len(p.SubUnit))

		// Optional SWA weight accumulators over final tail of epochs
		useSWA := swaStartFrac > 0 && swaStartFrac < 1.0 && epochs >= 6
		swaStartEp := int(float64(epochs) * swaStartFrac)
		var swaCV, swaCU, swaCB, swaW1, swaB1, swaW2, swaB2, swaW3, swaB3, swaSub []float64
		swaCount := 0
		if useSWA {
			swaCV = make([]float64, len(p.CrossV))
			swaCU = make([]float64, len(p.CrossU))
			swaCB = make([]float64, len(p.CrossB))
			swaW1 = make([]float64, len(p.W1))
			swaB1 = make([]float64, len(p.B1))
			swaW2 = make([]float64, len(p.W2))
			swaB2 = make([]float64, len(p.B2))
			swaW3 = make([]float64, len(p.W3))
			swaB3 = make([]float64, len(p.B3))
			swaSub = make([]float64, len(p.SubUnit))
		}

		order := make([]int32, N)
		for i := 0; i < N; i++ {
			order[i] = int32(i)
		}

		batchesPerEp := (N + cfg.BatchSize - 1) / cfg.BatchSize
		if batchesPerEp < 1 {
			batchesPerEp = 1
		}
		totalSteps := epochs * batchesPerEp
		warmupSteps := warmupEpochs * batchesPerEp
		if warmupSteps >= totalSteps/2 {
			warmupSteps = totalSteps / 4
		}

		const beta1, beta2, eps = 0.9, 0.999, 1e-8
		step := 0
		peakLR := cfg.LearningRate
		if warm {
			peakLR *= 0.20
		}

		for ep := 0; ep < epochs; ep++ {
			rng.shuffle32(order)
			for start := 0; start < N; {
				end := start + cfg.BatchSize
				if end > N || (N-end) < cfg.BatchSize/2 {
					end = N
				}
				batch := order[start:end]
				bsz := len(batch)
				start = end

				nw := numWorkers
				if bsz < 64 || nw <= 1 {
					nw = 1
				}
				if nw == 1 {
					clearV3Grads(&workerGrads[0])
					runCV3TrainChunk(&p, &workerGrads[0], batch, allX, allTargets, allHardNeg, softTargets)
				} else {
					var wg sync.WaitGroup
					wg.Add(nw)
					for w := 0; w < nw; w++ {
						c0 := (w * bsz) / nw
						c1 := ((w + 1) * bsz) / nw
						go func(wi, a, b int) {
							defer wg.Done()
							clearV3Grads(&workerGrads[wi])
							if a < b {
								runCV3TrainChunk(&p, &workerGrads[wi], batch[a:b], allX, allTargets, allHardNeg, softTargets)
							}
						}(w, c0, c1)
					}
					wg.Wait()
					for w := 1; w < nw; w++ {
						addV3Grads(&workerGrads[0], &workerGrads[w])
					}
				}

				step++
				var lr float64
				if warmupSteps > 0 && step <= warmupSteps {
					lr = peakLR * (0.10 + 0.90*float64(step)/float64(warmupSteps))
				} else {
					denom := float64(totalSteps - warmupSteps)
					if denom < 1 {
						denom = 1
					}
					prog := float64(step-warmupSteps) / denom
					if prog > 1.0 {
						prog = 1.0
					}
					cosF := 0.5 * (1.0 + math.Cos(math.Pi*prog))
					lr = peakLR * (0.03 + 0.97*cosF)
				}

				g0 := &workerGrads[0]
				invB := 1.0 / float64(bsz)

				// Global gradient norm clipping (maxNorm = 5.0) for ArcFace/Cross stability
				sqNorm := sumSqF32(g0.GW1) + sumSqF32(g0.GB1) + sumSqF32(g0.GW2) + sumSqF32(g0.GB2) +
					sumSqF32(g0.GW3) + sumSqF32(g0.GB3) + sumSqF32(g0.GCrossV) + sumSqF32(g0.GCrossU) +
					sumSqF32(g0.GCrossB) + sumSqF32(g0.GSub)
				gradNorm := math.Sqrt(sqNorm) * invB
				scale := invB
				if gradNorm > 5.0 {
					scale *= 5.0 / gradNorm
				}

				bc1 := 1.0 - math.Pow(beta1, float64(step))
				bc2 := 1.0 - math.Pow(beta2, float64(step))
				wd := cfg.WeightDecay

				if R > 0 {
					adamWUpdateF32(p.CrossV, g0.GCrossV, mCV, vCV, scale, lr, wd, beta1, beta2, bc1, bc2, eps)
					adamWUpdateF32(p.CrossU, g0.GCrossU, mCU, vCU, scale, lr, wd, beta1, beta2, bc1, bc2, eps)
					adamWUpdateF32(p.CrossB, g0.GCrossB, mCB, vCB, scale, lr, 0, beta1, beta2, bc1, bc2, eps)
				}
				adamWUpdateF32(p.W1, g0.GW1, mW1, vW1, scale, lr, wd, beta1, beta2, bc1, bc2, eps)
				adamWUpdateF32(p.B1, g0.GB1, mB1, vB1, scale, lr, 0, beta1, beta2, bc1, bc2, eps)
				adamWUpdateF32(p.W2, g0.GW2, mW2, vW2, scale, lr, wd, beta1, beta2, bc1, bc2, eps)
				adamWUpdateF32(p.B2, g0.GB2, mB2, vB2, scale, lr, 0, beta1, beta2, bc1, bc2, eps)
				adamWUpdateF32(p.W3, g0.GW3, mW3, vW3, scale, lr, wd, beta1, beta2, bc1, bc2, eps)
				adamWUpdateF32(p.B3, g0.GB3, mB3, vB3, scale, lr, 0, beta1, beta2, bc1, bc2, eps)
				if SubK > 0 {
					adamWUpdateF32(p.SubUnit, g0.GSub, mSub, vSub, scale, lr, 0, beta1, beta2, bc1, bc2, eps)
					normalizeSubCentersInPlace(p.SubUnit, numC*SubK, H2)
				}
				if cfg.Space == SpacePayload {
					zeroForbiddenPayloadV3Dims(&p)
				}
			}

			if useSWA && ep >= swaStartEp {
				swaCount++
				for i, v := range p.CrossV {
					swaCV[i] += float64(v)
				}
				for i, v := range p.CrossU {
					swaCU[i] += float64(v)
				}
				for i, v := range p.CrossB {
					swaCB[i] += float64(v)
				}
				for i, v := range p.W1 {
					swaW1[i] += float64(v)
				}
				for i, v := range p.B1 {
					swaB1[i] += float64(v)
				}
				for i, v := range p.W2 {
					swaW2[i] += float64(v)
				}
				for i, v := range p.B2 {
					swaB2[i] += float64(v)
				}
				for i, v := range p.W3 {
					swaW3[i] += float64(v)
				}
				for i, v := range p.B3 {
					swaB3[i] += float64(v)
				}
				for i, v := range p.SubUnit {
					swaSub[i] += float64(v)
				}
			}
		}

		if useSWA && swaCount > 0 {
			inv := 1.0 / float64(swaCount)
			for i := range p.CrossV {
				p.CrossV[i] = float32(swaCV[i] * inv)
			}
			for i := range p.CrossU {
				p.CrossU[i] = float32(swaCU[i] * inv)
			}
			for i := range p.CrossB {
				p.CrossB[i] = float32(swaCB[i] * inv)
			}
			for i := range p.W1 {
				p.W1[i] = float32(swaW1[i] * inv)
			}
			for i := range p.B1 {
				p.B1[i] = float32(swaB1[i] * inv)
			}
			for i := range p.W2 {
				p.W2[i] = float32(swaW2[i] * inv)
			}
			for i := range p.B2 {
				p.B2[i] = float32(swaB2[i] * inv)
			}
			for i := range p.W3 {
				p.W3[i] = float32(swaW3[i] * inv)
			}
			for i := range p.B3 {
				p.B3[i] = float32(swaB3[i] * inv)
			}
			for i := range p.SubUnit {
				p.SubUnit[i] = float32(swaSub[i] * inv)
			}
			if SubK > 0 {
				normalizeSubCentersInPlace(p.SubUnit, numC*SubK, H2)
			}
			if cfg.Space == SpacePayload {
				zeroForbiddenPayloadV3Dims(&p)
			}
		}

		return &deepHeadV3{
			InputDim:   D,
			CrossRank:  R,
			Hidden1:    H1,
			Hidden2:    H2,
			OutClasses: numC,
			SubCenters: SubK,
			CosScale:   cosScale,
			CosAlpha:   cosAlpha,
			CrossV:     p.CrossV,
			CrossU:     p.CrossU,
			CrossB:     p.CrossB,
			W1:         p.W1,
			B1:         p.B1,
			W2:         p.W2,
			B2:         p.B2,
			W3:         p.W3,
			B3:         p.B3,
			SubUnit:    p.SubUnit,
		}
	}

	// 3. Optional Multi-Teacher (+ AnchorTeacher Prior-Preserving) -> Single Student Ensemble Knowledge Distillation!
	var softTargets []float32
	anchorSoft := computeAnchorTeacherSoftTargets(cfg.AnchorTeacher, allX, labels, N, D, numC, distillTemp)
	if cfg.DistillTeachers >= 2 && N > 0 {
		tEpochs := cfg.TeacherEpochs
		if tEpochs <= 0 {
			tEpochs = (cfg.Epochs * 2) / 3
			if tEpochs < 12 {
				tEpochs = 12
			}
			if tEpochs > cfg.Epochs {
				tEpochs = cfg.Epochs
			}
		}
		softTargets = make([]float32, N*numC)
		tProbs := make([]float32, N*numC)
		invT := float32(1.0 / float64(cfg.DistillTeachers))
		for t := 0; t < cfg.DistillTeachers; t++ {
			teacher := trainSingle(cfg.Seed^uint64(t+1)*0x9e3779b9, tEpochs, nil)
			var fwg sync.WaitGroup
			nw := numWorkers
			if N < 1024 {
				nw = 1
			}
			fwg.Add(nw)
			for w := 0; w < nw; w++ {
				s0 := (w * N) / nw
				s1 := ((w + 1) * N) / nw
				go func(a, b int) {
					defer fwg.Done()
					if a < b {
						runCV3ForwardBatch(
							b-a, D, teacher.CrossRank, teacher.Hidden1, teacher.Hidden2, numC, teacher.SubCenters,
							teacher.CosScale, teacher.CosAlpha, distillTemp,
							allX[a*D:b*D], teacher.CrossV, teacher.CrossU, teacher.CrossB,
							teacher.W1, teacher.B1, teacher.W2, teacher.B2, teacher.W3, teacher.B3, teacher.SubUnit,
							tProbs[a*numC:b*numC],
						)
					}
				}(s0, s1)
			}
			fwg.Wait()
			for i := range softTargets {
				softTargets[i] += tProbs[i] * invT
			}
		}
		if len(anchorSoft) == N*numC {
			aw := cfg.AnchorWeight
			if aw <= 0 || aw >= 1.0 {
				aw = 0.35
			}
			fw := 1.0 - aw
			for i := range softTargets {
				softTargets[i] = fw*softTargets[i] + aw*anchorSoft[i]
			}
		}
	} else if len(anchorSoft) == N*numC {
		softTargets = anchorSoft
	}

	student := trainSingle(cfg.Seed^0x55aa55aa, cfg.Epochs, softTargets)
	var treeV3 *obliviousForestV3
	if cfg.UseObliviousTrees && cfg.TreeCount >= 0 {
		treeV3 = trainObliviousForestV3(student, allX, allTargets, allHardNeg, sampleWeights, classW, isAttackU8, N, D, numC, cfg)
	}
	optTemp := calibrateTemperatureV3WithTrees(student, treeV3, allX, allTargets, N)
	return student, treeV3, optTemp
}

// calibrateTemperatureV3 performs a fast 1D grid search over T in [0.65, 1.60] to minimize NLL on up to 2048 strided samples.
func calibrateTemperatureV3(v3 *deepHeadV3, allX []float32, allTargets []int32, N int) float32 {
	if v3 == nil || N <= 0 {
		return 1.0
	}
	D := v3.InputDim
	C := v3.OutClasses
	maxCal := 2048
	if N < maxCal {
		maxCal = N
	}
	calX := make([]float32, maxCal*D)
	calY := make([]int32, maxCal)
	for k := 0; k < maxCal; k++ {
		idx := (k * N) / maxCal
		copy(calX[k*D:(k+1)*D], allX[idx*D:(idx+1)*D])
		calY[k] = allTargets[idx]
	}
	rawLogits := make([]float32, maxCal*C)
	runCV3ForwardBatch(
		maxCal, D, v3.CrossRank, v3.Hidden1, v3.Hidden2, C, v3.SubCenters,
		v3.CosScale, v3.CosAlpha, 0,
		calX, v3.CrossV, v3.CrossU, v3.CrossB,
		v3.W1, v3.B1, v3.W2, v3.B2, v3.W3, v3.B3, v3.SubUnit,
		rawLogits,
	)

	bestT := 1.0
	bestNLL := 1e30
	for _, candT := range []float64{0.65, 0.75, 0.85, 0.95, 1.00, 1.10, 1.25, 1.40, 1.60} {
		invT := 1.0 / candT
		var nll float64
		for i := 0; i < maxCal; i++ {
			lg := rawLogits[i*C : (i+1)*C]
			maxL := -1e30
			for c := 0; c < C; c++ {
				v := float64(lg[c]) * invT
				if v > maxL {
					maxL = v
				}
			}
			var sumExp float64
			for c := 0; c < C; c++ {
				sumExp += math.Exp(float64(lg[c])*invT - maxL)
			}
			y := int(calY[i])
			nll -= (float64(lg[y])*invT - maxL) - math.Log(sumExp)
		}
		if nll < bestNLL {
			bestNLL = nll
			bestT = candT
		}
	}
	return float32(bestT)
}

func sigmoid64(x float64) float64 {
	if x >= 0 {
		return 1.0 / (1.0 + math.Exp(-x))
	}
	e := math.Exp(x)
	return e / (1.0 + e)
}

// runGoV3TrainChunk is the exact pure-Go reference fallback for sv_train_v3_chunk (used when CGO_ENABLED=0).
func runGoV3TrainChunk(
	p *v3TrainParams,
	g *v3TrainGrads,
	sampleIdxs []int32,
	allX []float32,
	allTargets []int32,
	allHardNeg []uint8,
	allSoftTargets []float32,
) {
	cosM := math.Cos(float64(p.ArcMargin))
	sinM := math.Sin(float64(p.ArcMargin))
	thresh := math.Cos(math.Pi - float64(p.ArcMargin))
	mm := sinM * float64(p.ArcMargin)
	matW := float64(p.MatWeight)
	if p.D <= 64 {
		matW = 0
	}

	var nzIdx [256]int
	var nzVal [256]float64
	var zc [32]float64
	var xcNZ [256]float64
	var a1, sig1, h1 [192]float64
	var a2, sig2, silu2, h2, ehat [128]float64
	var rawLogits, adjLogits, bestCos, probs, dLogits [64]float64
	var bestSub [64]int
	var dh2, dehat [128]float64
	var dh1 [192]float64
	var dxcNZ [256]float64
	var dzc [32]float64

	samplePass := func(x []float32, y int, isHardNeg bool, softTgt []float32, activeD int, lossScale float64) {
		D, R, H1, H2, C, SubK := p.D, p.R, p.H1, p.H2, p.CNum, p.SubK
		nz := 0
		for d := 0; d < activeD; d++ {
			if x[d] != 0 {
				nzIdx[nz] = d
				nzVal[nz] = float64(x[d])
				nz++
			}
		}
		if nz == 0 {
			return
		}
		if R > 0 {
			for r := 0; r < R; r++ {
				vr := p.CrossV[r*D : (r+1)*D]
				var acc float64
				for k := 0; k < nz; k++ {
					acc += float64(vr[nzIdx[k]]) * nzVal[k]
				}
				zc[r] = acc
			}
			for k := 0; k < nz; k++ {
				d := nzIdx[k]
				ud := p.CrossU[d*R : (d+1)*R]
				u := float64(p.CrossB[d])
				for r := 0; r < R; r++ {
					u += float64(ud[r]) * zc[r]
				}
				xcNZ[k] = nzVal[k] * (1.0 + u)
			}
		} else {
			for k := 0; k < nz; k++ {
				xcNZ[k] = nzVal[k]
			}
		}

		for h := 0; h < H1; h++ {
			row := p.W1[h*D : (h+1)*D]
			acc := float64(p.B1[h])
			for k := 0; k < nz; k++ {
				acc += float64(row[nzIdx[k]]) * xcNZ[k]
			}
			a1[h] = acc
			sg := sigmoid64(acc)
			sig1[h] = sg
			h1[h] = acc * sg
		}

		normSq := 1e-8
		for j := 0; j < H2; j++ {
			row := p.W2[j*H1 : (j+1)*H1]
			acc := float64(p.B2[j])
			for h := 0; h < H1; h++ {
				acc += float64(row[h]) * h1[h]
			}
			a2[j] = acc
			sg := sigmoid64(acc)
			sig2[j] = sg
			sv := acc * sg
			silu2[j] = sv
			v := sv
			if j < H1 {
				v += h1[j]
			}
			h2[j] = v
			normSq += v * v
		}
		invNorm := 1.0 / math.Sqrt(normSq)
		for j := 0; j < H2; j++ {
			ehat[j] = h2[j] * invNorm
		}

		useCos := SubK > 0 && p.CosAlpha > 0
		linW := 1.0 - float64(p.CosAlpha)
		cosW := float64(p.CosAlpha) * float64(p.CosScale)
		dPhiDSy := 1.0
		maxAdj := -1e30

		for c := 0; c < C; c++ {
			row := p.W3[c*H2 : (c+1)*H2]
			lin := float64(p.B3[c])
			for j := 0; j < H2; j++ {
				lin += float64(row[j]) * h2[j]
			}
			bCos := -1.0
			bK := 0
			if useCos {
				for k := 0; k < SubK; k++ {
					off := (c*SubK + k) * H2
					sRow := p.SubUnit[off : off+H2]
					var dot float64
					for j := 0; j < H2; j++ {
						dot += float64(sRow[j]) * ehat[j]
					}
					if dot > bCos {
						bCos = dot
						bK = k
					}
				}
			}
			bestCos[c] = bCos
			bestSub[c] = bK
			effCos := bCos
			if c == y && useCos && p.ArcMargin > 0 {
				sy := bCos
				if sy > 0.9995 {
					sy = 0.9995
				}
				if sy < -0.9995 {
					sy = -0.9995
				}
				if sy > thresh {
					sinTh := math.Sqrt(1.0 - sy*sy)
					effCos = sy*cosM - sinTh*sinM
					dPhiDSy = cosM + (sy/(sinTh+1e-4))*sinM
					if dPhiDSy < 0.2 {
						dPhiDSy = 0.2
					}
					if dPhiDSy > 3.5 {
						dPhiDSy = 3.5
					}
				} else {
					effCos = sy - mm
					dPhiDSy = 1.0
				}
			}
			baseL := lin
			rawL := lin
			if useCos {
				baseL = linW*lin + cosW*effCos
				rawL = linW*lin + cosW*bCos
			}
			rawLogits[c] = rawL
			aL := baseL + float64(p.LogitAdjTau)*float64(p.LogPrior[c])
			adjLogits[c] = aL
			if aL > maxAdj {
				maxAdj = aL
			}
		}

		var sumExp float64
		for c := 0; c < C; c++ {
			e := math.Exp(adjLogits[c] - maxAdj)
			probs[c] = e
			sumExp += e
		}
		var atkProb float64
		for c := 0; c < C; c++ {
			probs[c] /= sumExp
			if p.IsAttack[c] != 0 {
				atkProb += probs[c]
			}
		}

		py := probs[y]
		focal := 1.0
		if p.FocalGamma > 0 {
			om := math.Max(1.0-py, 0.02)
			focal = math.Pow(om, float64(p.FocalGamma)) * 1.55
		}
		hnMult := 1.0
		if p.IsAttack[y] == 0 {
			if isHardNeg {
				hnMult += 0.65
			}
			if atkProb > 0.10 {
				hnMult += float64(p.HardNegBoost) * atkProb
			}
		}
		hardScale := 1.0
		if len(softTgt) == C && p.DistillAlpha > 0 {
			hardScale = 1.0 - float64(p.DistillAlpha)
		}
		sampleW := float64(p.ClassW[y]) * focal * hnMult * lossScale * hardScale
		offSmooth := float64(p.LabelSmooth) / float64(C)
		onSmooth := (1.0 - float64(p.LabelSmooth)) + offSmooth
		for c := 0; c < C; c++ {
			tgt := offSmooth
			if c == y {
				tgt = onSmooth
			}
			dLogits[c] = (probs[c] - tgt) * sampleW
		}

		if p.IsAttack[y] == 0 && activeD >= 128 && atkProb > 0.03 && p.HardNegBoost > 0 {
			fpScale := float64(p.HardNegBoost) * 0.72 * float64(p.ClassW[y]) * lossScale
			if isHardNeg {
				fpScale *= 1.45
			}
			for c := 0; c < C; c++ {
				if p.IsAttack[c] != 0 {
					dLogits[c] += probs[c] * (1.0 - atkProb) * fpScale
				} else {
					dLogits[c] -= probs[c] * atkProb * fpScale
				}
			}
		}

		if len(p.ConfusePenalty) >= C*C && activeD >= 64 {
			penRow := p.ConfusePenalty[y*C : (y+1)*C]
			omY := (1.0 - py) + 0.20
			repBase := float64(p.ClassW[y]) * lossScale * hardScale * omY
			if p.IsAttack[y] == 0 && isHardNeg {
				repBase *= 1.35
			}
			var sumPush float64
			for c := 0; c < C; c++ {
				pen := float64(penRow[c])
				if pen > 0 && probs[c] > 0.008 {
					push := pen * probs[c] * repBase
					dLogits[c] += push
					sumPush += push
				}
			}
			dLogits[y] -= sumPush
		}

		if len(softTgt) == C && p.DistillAlpha > 0 && activeD == D {
			Td := float64(p.DistillT)
			if Td <= 0.5 {
				Td = 2.0
			}
			invTd := 1.0 / Td
			maxR := -1e30
			for c := 0; c < C; c++ {
				if rawLogits[c]*invTd > maxR {
					maxR = rawLogits[c] * invTd
				}
			}
			var pStu [64]float64
			var sR float64
			for c := 0; c < C; c++ {
				e := math.Exp(rawLogits[c]*invTd - maxR)
				pStu[c] = e
				sR += e
			}
			kdW := float64(p.DistillAlpha) * Td * float64(p.ClassW[y]) * lossScale
			for c := 0; c < C; c++ {
				dLogits[c] += (pStu[c]/sR - float64(softTgt[c])) * kdW
			}
		}

		clear(dh2[:H2])
		clear(dehat[:H2])
		for c := 0; c < C; c++ {
			dl := dLogits[c]
			dlLin := dl
			if useCos {
				dlLin *= linW
			}
			g.GB3[c] += float32(dlLin)
			gw3Row := g.GW3[c*H2 : (c+1)*H2]
			w3Row := p.W3[c*H2 : (c+1)*H2]
			for j := 0; j < H2; j++ {
				gw3Row[j] += float32(dlLin * h2[j])
				dh2[j] += dlLin * float64(w3Row[j])
			}
			if useCos {
				dlCos := dl * cosW
				if c == y {
					dlCos *= dPhiDSy
				}
				subOff := (c*SubK + bestSub[c]) * H2
				sRow := p.SubUnit[subOff : subOff+H2]
				gsRow := g.GSub[subOff : subOff+H2]
				for j := 0; j < H2; j++ {
					gsRow[j] += float32(dlCos * ehat[j])
					dehat[j] += dlCos * float64(sRow[j])
				}
			}
		}
		if useCos {
			var dotED float64
			for j := 0; j < H2; j++ {
				dotED += ehat[j] * dehat[j]
			}
			for j := 0; j < H2; j++ {
				dh2[j] += (dehat[j] - ehat[j]*dotED) * invNorm
			}
		}

		clear(dh1[:H1])
		for j := 0; j < H2; j++ {
			if j < H1 {
				dh1[j] += dh2[j]
			}
			dsilu := sig2[j] + silu2[j]*(1.0-sig2[j])
			da2 := dh2[j] * dsilu
			g.GB2[j] += float32(da2)
			gw2Row := g.GW2[j*H1 : (j+1)*H1]
			w2Row := p.W2[j*H1 : (j+1)*H1]
			for h := 0; h < H1; h++ {
				gw2Row[h] += float32(da2 * h1[h])
				dh1[h] += da2 * float64(w2Row[h])
			}
		}

		clear(dxcNZ[:nz])
		for h := 0; h < H1; h++ {
			dsilu := sig1[h] + h1[h]*(1.0-sig1[h])
			da1 := dh1[h] * dsilu
			g.GB1[h] += float32(da1)
			gw1Row := g.GW1[h*D : (h+1)*D]
			w1Row := p.W1[h*D : (h+1)*D]
			for k := 0; k < nz; k++ {
				d := nzIdx[k]
				gw1Row[d] += float32(da1 * xcNZ[k])
				dxcNZ[k] += da1 * float64(w1Row[d])
			}
		}

		if R > 0 {
			clear(dzc[:R])
			for k := 0; k < nz; k++ {
				d := nzIdx[k]
				du := dxcNZ[k] * nzVal[k]
				g.GCrossB[d] += float32(du)
				guRow := g.GCrossU[d*R : (d+1)*R]
				uRow := p.CrossU[d*R : (d+1)*R]
				for r := 0; r < R; r++ {
					guRow[r] += float32(du * zc[r])
					dzc[r] += du * float64(uRow[r])
				}
			}
			for r := 0; r < R; r++ {
				dr := dzc[r]
				if dr == 0 {
					continue
				}
				gvRow := g.GCrossV[r*D : (r+1)*D]
				for k := 0; k < nz; k++ {
					gvRow[nzIdx[k]] += float32(dr * nzVal[k])
				}
			}
		}
	}

	for i, sidx := range sampleIdxs {
		idx := int(sidx)
		xi := allX[idx*p.D : (idx+1)*p.D]
		y := int(allTargets[idx])
		w := 1.0
		if len(p.SampleWeights) > 0 {
			w = float64(p.SampleWeights[idx])
		}
		hn := allHardNeg[idx] != 0
		var soft []float32
		if len(allSoftTargets) > 0 {
			soft = allSoftTargets[idx*p.CNum : (idx+1)*p.CNum]
		}
		if matW > 0 {
			samplePass(xi, y, hn, soft, p.D, w*(1.0-matW*0.5))
			subD := 64
			if p.D == 256 && (i&1) == 1 {
				subD = 128
			}
			subScale := matW
			if hn && subD == 64 {
				subScale = matW * 0.25
			}
			samplePass(xi, y, false, nil, subD, w*subScale)
		} else {
			samplePass(xi, y, hn, soft, p.D, w)
		}
	}
}

// mergeUncoveredAnchorPrototypes preserves rare long-tail quality centers from an AnchorTeacher
// when their subspace region is not yet covered (block-cosine < 0.85) by locally fitted prototypes,
// bounded by the configured per-class capacity.
func mergeUncoveredAnchorPrototypes(local []Prototype, anchor *Model, label string, maxK int) []Prototype {
	if anchor == nil || len(local) >= maxK {
		return local
	}
	var anchorProtos []Prototype
	for i := range anchor.Classes {
		if anchor.Classes[i].Meta.Name == label {
			anchorProtos = anchor.Classes[i].Prototypes
			break
		}
	}
	if len(anchorProtos) == 0 {
		return local
	}
	D := anchor.effectiveDim()
	out := append([]Prototype(nil), local...)
	for _, ap := range anchorProtos {
		if len(out) >= maxK {
			break
		}
		if len(ap.UnitCenter) < D || len(ap.RawMean) < D {
			continue
		}
		bestSim := float32(-1.0)
		for i := range out {
			sim := unitBlockCosine(ap.UnitCenter[:D], out[i].UnitCenter[:D])
			if sim > bestSim {
				bestSim = sim
			}
		}
		if bestSim < 0.85 {
			cnt := ap.Count / 2
			if cnt < 3 {
				cnt = 3
			}
			out = append(out, Prototype{
				UnitCenter: append([]float32(nil), ap.UnitCenter[:D]...),
				RawMean:    append([]float32(nil), ap.RawMean[:D]...),
				RadiusP95:  ap.RadiusP95,
				Count:      cnt,
			})
		}
	}
	return out
}

// computeAnchorTeacherSoftTargets evaluates a pre-trained AnchorTeacher (DeepV3 + TreeV3 + ClassBias)
// across all N prepared input vectors at temperature distillTemp, mapping teacher classes onto labels.
func computeAnchorTeacherSoftTargets(anchor *Model, allX []float32, labels []string, N, D, numC int, distillTemp float32) []float32 {
	if anchor == nil || anchor.DeepV3 == nil || N <= 0 || numC < 2 {
		return nil
	}
	av3 := anchor.DeepV3
	if av3.InputDim != D || av3.OutClasses <= 0 {
		return nil
	}
	aMap := make([]int, numC)
	matched := 0
	for c, lbl := range labels {
		aMap[c] = -1
		for ai := 0; ai < minInt(len(anchor.Classes), av3.OutClasses); ai++ {
			if anchor.Classes[ai].Meta.Name == lbl {
				aMap[c] = ai
				matched++
				break
			}
		}
	}
	if matched < numC {
		return nil
	}
	aC := av3.OutClasses
	rawLogits := make([]float32, N*aC)
	nw := runtime.NumCPU()
	if nw > 8 {
		nw = 8
	}
	if nw < 1 || N < 1024 {
		nw = 1
	}
	var wg sync.WaitGroup
	wg.Add(nw)
	for w := 0; w < nw; w++ {
		s0 := (w * N) / nw
		s1 := ((w + 1) * N) / nw
		go func(a, b int) {
			defer wg.Done()
			if a < b {
				runCV3ForwardBatch(
					b-a, D, av3.CrossRank, av3.Hidden1, av3.Hidden2, aC, av3.SubCenters,
					av3.CosScale, av3.CosAlpha, 0,
					allX[a*D:b*D], av3.CrossV, av3.CrossU, av3.CrossB,
					av3.W1, av3.B1, av3.W2, av3.B2, av3.W3, av3.B3, av3.SubUnit,
					rawLogits[a*aC:b*aC],
				)
			}
		}(s0, s1)
	}
	wg.Wait()

	if distillTemp <= 0.1 {
		distillTemp = 2.0
	}
	invT := 1.0 / float64(distillTemp)
	out := make([]float32, N*numC)
	var lgBuf [64]float64
	for i := 0; i < N; i++ {
		row := rawLogits[i*aC : (i+1)*aC]
		for ac := 0; ac < aC && ac < len(lgBuf); ac++ {
			lgBuf[ac] = float64(row[ac])
		}
		if anchor.TreeV3 != nil {
			anchor.TreeV3.addLogitsPureGo(allX[i*D:(i+1)*D], D, lgBuf[:minInt(aC, len(lgBuf))])
		}
		maxL := -1e30
		for c := 0; c < numC; c++ {
			v := lgBuf[aMap[c]] * invT
			if v > maxL {
				maxL = v
			}
		}
		var sumE float64
		dst := out[i*numC : (i+1)*numC]
		for c := 0; c < numC; c++ {
			e := math.Exp(lgBuf[aMap[c]]*invT - maxL)
			dst[c] = float32(e)
			sumE += e
		}
		if sumE > 0 {
			invS := float32(1.0 / sumE)
			for c := 0; c < numC; c++ {
				dst[c] *= invS
			}
		}
	}
	return out
}

// GraftLexical fits only the lexical head on a released arithmetic-fusion
// DeepV3 model. Vector-only inference retains the original fusion and policy.
func GraftLexical(base *Model, training []Sample) (*Model, error) {
	if base == nil || base.Space != SpacePayload || base.DeepV3 == nil || base.effectiveDim() != DimPVec2x || base.logitFusion {
		return nil, errors.New("secvec: graft requires a 128d arithmetic-fusion DeepV3 payload model")
	}
	m := base.Clone()
	prefix, err := base.Downgrade(DimPVec)
	if err != nil {
		return nil, err
	}
	freeze := func(x *Model) *neuralCalibration {
		bias := make([]float32, x.DeepV3.OutClasses)
		if x.TreeV3 != nil {
			copy(bias, x.TreeV3.ClassBias)
		}
		return &neuralCalibration{Temp: x.MLPTemp, Bias: bias, Arithmetic: true}
	}
	m.vectorCal, m.prefixVectorCal = freeze(base), freeze(prefix)
	m.logitFusion, m.dampLexical = true, true
	ids := make(map[string]int, len(m.Classes))
	for i, c := range m.Classes {
		ids[c.Meta.Name] = i
	}
	m.lexical, err = fitLexicalResidual(m, training, ids)
	if err != nil {
		return nil, err
	}
	m.cFast = buildCFastModel(m)
	return m, nil
}
