package secvec

import (
	"errors"
	"math"

	"github.com/yaklang/minirehs/morpheme"
	"github.com/yaklang/minirehs/ragel"
)

var sketchCoordPrefixPlan = func() *ragel.BytePatternPlan {
	p, err := ragel.CompileBytePatternPlan(ragel.BytePatternSpec{
		Patterns: []ragel.BytePattern{
			{ID: 0, Text: "sketch_"},
			{ID: 1, Text: "ngram_sketch_"},
		},
	})
	if err != nil {
		panic(err)
	}
	return p
}()

// MorphemeRepKind selects which feature representation from Section 10.7 is evaluated
// by the lightweight sidecar learner.
type MorphemeRepKind uint8

const (
	RepSemantic32       MorphemeRepKind = iota // [0..31]  Basic Atoms + Boundary Evidence (32d)
	RepSemantic64                              // [0..63]  + Composite Atoms + Partial AST & Relations (64d)
	RepSemantic128                             // [0..127] + Language Affinity + Role Transitions + Count-Sketch (128d)
	RepManualSemantic                          // [0..79]  Pure explainable manual semantic features (80d)
	RepCompositeOnly                           // [32..63] Composite + Partial AST + Relation statistics only (32d)
	RepTransitionMatrix                        // [80..103] Role-Family Markov Transition Matrix only (24d)
	RepCountSketch                             // [104..127] Structural Bigram Count-Sketch only (24d)
	RepFusedPVec2x256                          // [PVec2x(128) || Semantic128(128)] Full 256d fusion (10.7G/H)
	RepSemanticCore                            // L1–L5, L6 prose/fence/context and role transitions, no sketch
	RepFusedCore                               // PVec2x with the same 94 semantic features
)

func (r MorphemeRepKind) Name() string {
	switch r {
	case RepSemantic32:
		return "Semantic32(32d)"
	case RepSemantic64:
		return "Semantic64(64d)"
	case RepSemantic128:
		return "Semantic128(128d)"
	case RepManualSemantic:
		return "ManualSemantic(80d)"
	case RepCompositeOnly:
		return "CompositeAndRelations(32d)"
	case RepTransitionMatrix:
		return "RoleTransitionMatrix(24d)"
	case RepCountSketch:
		return "StructuralCountSketch(24d)"
	case RepFusedPVec2x256:
		return "Fused_PVec2x_Semantic128(256d)"
	case RepSemanticCore:
		return "SemanticCore(94d)"
	case RepFusedCore:
		return "Fused_PVec2x_SemanticCore(222d)"
	default:
		return "UnknownRep"
	}
}

func (r MorphemeRepKind) Dim() int {
	switch r {
	case RepSemantic32, RepCompositeOnly:
		return 32
	case RepSemantic64:
		return 64
	case RepSemantic128:
		return 128
	case RepManualSemantic:
		return 80
	case RepTransitionMatrix, RepCountSketch:
		return 24
	case RepFusedPVec2x256:
		return 256
	case RepSemanticCore:
		return coreSemanticDims
	case RepFusedCore:
		return DimPVec2x + coreSemanticDims
	default:
		return 128
	}
}

const coreSemanticDims = 64 + (104 - 74)

func projectCore(dst []float32, v *morpheme.Semantic128) {
	copy(dst[:64], v[:64])
	copy(dst[64:], v[74:104])
}

// ExtractMorphemeRepresentation slices or fuses the requested representation vector.
func ExtractMorphemeRepresentation(rep MorphemeRepKind, mv morpheme.Semantic128, p2 *PVec2x) []float32 {
	switch rep {
	case RepSemantic32:
		out := make([]float32, 32)
		copy(out, mv[:32])
		return out
	case RepSemantic64:
		out := make([]float32, 64)
		copy(out, mv[:64])
		return out
	case RepSemantic128:
		out := make([]float32, 128)
		copy(out, mv[:128])
		return out
	case RepManualSemantic:
		out := make([]float32, 80)
		copy(out, mv[:80])
		return out
	case RepCompositeOnly:
		out := make([]float32, 32)
		copy(out, mv[32:64])
		return out
	case RepTransitionMatrix:
		out := make([]float32, 24)
		copy(out, mv[80:104])
		return out
	case RepCountSketch:
		out := make([]float32, 24)
		copy(out, mv[104:128])
		return out
	case RepSemanticCore, RepFusedCore:
		out := make([]float32, rep.Dim())
		if rep == RepFusedCore && p2 != nil {
			copy(out[:DimPVec2x], p2[:])
		}
		projectCore(out[len(out)-coreSemanticDims:], &mv)
		return out
	case RepFusedPVec2x256:
		out := make([]float32, 256)
		if p2 != nil {
			copy(out[:128], p2[:])
		}
		copy(out[128:], mv[:])
		return out
	default:
		out := make([]float32, 128)
		copy(out, mv[:128])
		return out
	}
}

// AuthorizedMorphemeSample holds one training sample derived strictly from authorized
// training corpora (e.g., BuildPayloadBenchmarkDataset() trainSet in corpus.go).
// Governance rule (Section 10.7 & 14.4): NEVER pass evaluation_only / training_eligible=false
// records into TrainMorphemeSidecarModel!
type AuthorizedMorphemeSample struct {
	Payload        []byte
	Label          string
	IsAttack       bool
	IsHardNegative bool
	GroupKey       string
}

// MorphemeSidecarModel is a deterministic, lightweight fixed-dimension multi-class + binary
// regularized linear & class-centroid sidecar classifier (Section 10.7H).
// Online inference performs a single O(D * C) dot-product pass with zero heap allocations.
type MorphemeSidecarModel struct {
	Version        string
	Rep            MorphemeRepKind
	Dim            int
	Classes        []string
	ClassIsAttack  []bool
	W              []float64 // [numClasses * Dim] L2-regularized multinomial logistic weights
	B              []float64 // [numClasses] biases
	Centroids      []float64 // [numClasses * Dim] unit-normalized class centroids
	TrainSamples   int
	ProvenanceNote string
}

// MorphemeSidecarPrediction is the online inference output of MorphemeSidecarModel.
type MorphemeSidecarPrediction struct {
	TopClass   string
	IsAttack   bool
	AttackProb float64
	TopProb    float64
	CosSim     float64
}

// TrainMorphemeSidecarModel fits a deterministic L2-regularized multinomial logistic +
// cosine-centroid model strictly on authorized training samples using mini-batch AdamW
// with fixed seed (zero contact with evaluation sets).
func TrainMorphemeSidecarModel(
	samples []AuthorizedMorphemeSample,
	rep MorphemeRepKind,
	provenance string,
) (*MorphemeSidecarModel, error) {
	return trainMorpheme(samples, rep, provenance, nil)
}

type localProjection func(*morpheme.Workspace, *morpheme.Semantic128) [islandDims]float32

func trainMorpheme(samples []AuthorizedMorphemeSample, rep MorphemeRepKind, provenance string, local localProjection) (*MorphemeSidecarModel, error) {
	if len(samples) < 16 {
		return nil, errors.New("secvec: insufficient authorized training samples for MorphemeSidecarModel")
	}

	dim := rep.Dim()
	if local != nil {
		dim = islandDims
	}
	classIndex := make(map[string]int)
	var classes []string
	var classAttack []bool

	ws := morpheme.NewWorkspace()
	cfg := morpheme.DefaultConfig()

	feats := make([][]float32, len(samples))
	targets := make([]int, len(samples))
	weights := make([]float64, len(samples))

	for i, s := range samples {
		cIdx, ok := classIndex[s.Label]
		if !ok {
			cIdx = len(classes)
			classIndex[s.Label] = cIdx
			classes = append(classes, s.Label)
			classAttack = append(classAttack, s.IsAttack)
		}
		targets[i] = cIdx
		if s.IsHardNegative && !s.IsAttack {
			weights[i] = 2.2 // Match DefaultTrainConfig HardNegBoost
		} else {
			weights[i] = 1.0
		}

		ws.Scan(s.Payload, cfg)
		var mv morpheme.Semantic128
		if local != nil {
			mv = ws.ProjectContentVector()
		} else {
			mv = ws.ProjectVector()
		}
		var p2 *PVec2x
		if rep == RepFusedPVec2x256 || rep == RepFusedCore {
			v2 := EmbedPayload2x(s.Payload)
			p2 = &v2
		}
		if local != nil {
			x := local(ws, &mv)
			feats[i] = x[:]
		} else {
			feats[i] = ExtractMorphemeRepresentation(rep, mv, p2)
		}
	}

	numC := len(classes)
	if numC < 2 {
		return nil, errors.New("secvec: at least 2 classes required")
	}

	// Compute unit-normalized class centroids
	centroids := make([]float64, numC*dim)
	counts := make([]float64, numC)
	for i, x := range feats {
		c := targets[i]
		counts[c]++
		base := c * dim
		for d := 0; d < dim; d++ {
			centroids[base+d] += float64(x[d])
		}
	}
	for c := 0; c < numC; c++ {
		base := c * dim
		var normSq float64
		if counts[c] > 0 {
			for d := 0; d < dim; d++ {
				centroids[base+d] /= counts[c]
				normSq += centroids[base+d] * centroids[base+d]
			}
		}
		if normSq > 1e-12 {
			inv := 1.0 / math.Sqrt(normSq)
			for d := 0; d < dim; d++ {
				centroids[base+d] *= inv
			}
		}
	}

	// Deterministic L2-regularized multinomial logistic training (AdamW, fixed seed)
	W := make([]float64, numC*dim)
	B := make([]float64, numC)
	mW := make([]float64, numC*dim)
	vW := make([]float64, numC*dim)
	mB := make([]float64, numC)
	vB := make([]float64, numC)
	gradW := make([]float64, numC*dim)
	gradB := make([]float64, numC)
	probs := make([]float64, numC)

	const (
		epochs = 45
		lr     = 0.035
		l2     = 1.5e-3
		beta1  = 0.9
		beta2  = 0.999
		eps    = 1e-8
	)

	// Deterministic index permutation via splitmix64
	order := make([]int, len(samples))
	for i := range order {
		order[i] = i
	}
	rng := uint64(20261223)
	step := 0

	for ep := 0; ep < epochs; ep++ {
		for i := len(order) - 1; i > 0; i-- {
			rng += 0x9e3779b97f4a7c15
			z := rng
			z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9
			z = (z ^ (z >> 27)) * 0x94d049bb133111eb
			z = z ^ (z >> 31)
			j := int(z % uint64(i+1))
			order[i], order[j] = order[j], order[i]
		}

		curLR := lr * (1.0 - 0.5*float64(ep)/float64(epochs))
		batchSize := 32
		for start := 0; start < len(order); start += batchSize {
			end := start + batchSize
			if end > len(order) {
				end = len(order)
			}
			for k := range gradW {
				gradW[k] = 0
			}
			for k := range gradB {
				gradB[k] = 0
			}
			var wSum float64
			for idx := start; idx < end; idx++ {
				si := order[idx]
				x := feats[si]
				y := targets[si]
				sw := weights[si]
				wSum += sw

				maxLogit := -1e30
				for c := 0; c < numC; c++ {
					s := B[c]
					base := c * dim
					for d := 0; d < dim; d++ {
						s += W[base+d] * float64(x[d])
					}
					probs[c] = s
					if s > maxLogit {
						maxLogit = s
					}
				}
				var sumExp float64
				for c := 0; c < numC; c++ {
					e := math.Exp(probs[c] - maxLogit)
					probs[c] = e
					sumExp += e
				}
				invSum := 1.0 / sumExp
				for c := 0; c < numC; c++ {
					p := probs[c] * invSum
					diff := p
					if c == y {
						diff -= 1.0
					}
					g := diff * sw
					gradB[c] += g
					base := c * dim
					for d := 0; d < dim; d++ {
						if x[d] != 0 {
							gradW[base+d] += g * float64(x[d])
						}
					}
				}
			}

			if wSum <= 0 {
				continue
			}
			step++
			invW := 1.0 / wSum
			bc1 := 1.0 - math.Pow(beta1, float64(step))
			bc2 := 1.0 - math.Pow(beta2, float64(step))

			for k := range W {
				g := gradW[k]*invW + l2*W[k]
				mW[k] = beta1*mW[k] + (1-beta1)*g
				vW[k] = beta2*vW[k] + (1-beta2)*g*g
				mHat := mW[k] / bc1
				vHat := vW[k] / bc2
				W[k] -= curLR * mHat / (math.Sqrt(vHat) + eps)
			}
			for c := range B {
				g := gradB[c] * invW
				mB[c] = beta1*mB[c] + (1-beta1)*g
				vB[c] = beta2*vB[c] + (1-beta2)*g*g
				mHat := mB[c] / bc1
				vHat := vB[c] / bc2
				B[c] -= curLR * mHat / (math.Sqrt(vHat) + eps)
			}
		}
	}

	return &MorphemeSidecarModel{
		Version:        MorphemeSidecarVersion,
		Rep:            rep,
		Dim:            dim,
		Classes:        classes,
		ClassIsAttack:  classAttack,
		W:              W,
		B:              B,
		Centroids:      centroids,
		TrainSamples:   len(samples),
		ProvenanceNote: provenance,
	}, nil
}

// PredictVector runs O(D * C) online inference on a pre-extracted feature slice.
func (m *MorphemeSidecarModel) PredictVector(x []float32) MorphemeSidecarPrediction {
	if m == nil || len(x) < m.Dim || len(m.Classes) == 0 {
		return MorphemeSidecarPrediction{}
	}
	numC := len(m.Classes)
	var logitsBuf [32]float64
	var logits []float64
	if numC <= len(logitsBuf) {
		logits = logitsBuf[:numC]
	} else {
		logits = make([]float64, numC)
	}

	maxLogit := -1e30
	for c := 0; c < numC; c++ {
		s := m.B[c]
		base := c * m.Dim
		for d := 0; d < m.Dim; d++ {
			s += m.W[base+d] * float64(x[d])
		}
		logits[c] = s
		if s > maxLogit {
			maxLogit = s
		}
	}

	var sumExp, atkExp float64
	bestC := 0
	bestExp := -1.0
	for c := 0; c < numC; c++ {
		e := math.Exp(logits[c] - maxLogit)
		sumExp += e
		if m.ClassIsAttack[c] {
			atkExp += e
		}
		if e > bestExp {
			bestExp = e
			bestC = c
		}
	}

	var xNormSq, dot float64
	bestBase := bestC * m.Dim
	for d := 0; d < m.Dim; d++ {
		v := float64(x[d])
		xNormSq += v * v
		dot += v * m.Centroids[bestBase+d]
	}
	var cosSim float64
	if xNormSq > 1e-12 {
		cosSim = dot / math.Sqrt(xNormSq)
	}

	return MorphemeSidecarPrediction{
		TopClass:   m.Classes[bestC],
		IsAttack:   m.ClassIsAttack[bestC],
		AttackProb: atkExp / sumExp,
		TopProb:    bestExp / sumExp,
		CosSim:     cosSim,
	}
}

// SidecarFeatureAttribution quantifies a single coordinate's signed log-odds push
// toward Attack (> 0) vs Benign (< 0) in MorphemeSidecarModel.
type SidecarFeatureAttribution struct {
	Dim            int     `json:"dim"`
	Space          string  `json:"space"`
	Name           string  `json:"name"`
	Value          float32 `json:"value"`
	LogOddsContrib float64 `json:"log_odds_contrib"`
	TopClassWeight float64 `json:"top_class_weight"`
}

// PVec2xDimSpecName returns the white/grey/opaque coordinate name from dims.go for [0..255].
func PVec2xDimSpecName(idx int) (name, cnName string, isWhiteBox bool) {
	if idx < 0 || idx >= len(allDimSpecs) {
		return "", "", false
	}
	sp := allDimSpecs[idx]
	return sp.Name, sp.CNName, sp.Kind == InterpWhiteBox
}

// ExplainVector computes exact per-feature probability-weighted attack-vs-benign log-odds
// contributions for online/offline diagnostics, returning up to topK attack-pushing
// coordinates (LogOddsContrib > 0) and up to topK benign-pulling coordinates (LogOddsContrib < 0).
func (m *MorphemeSidecarModel) ExplainVector(x []float32, topK int) (
	pred MorphemeSidecarPrediction,
	attackPush []SidecarFeatureAttribution,
	benignPull []SidecarFeatureAttribution,
) {
	if m == nil || len(x) < m.Dim || len(m.Classes) == 0 {
		return MorphemeSidecarPrediction{}, nil, nil
	}
	numC := len(m.Classes)
	logits := make([]float64, numC)
	maxLogit := -1e30
	for c := 0; c < numC; c++ {
		s := m.B[c]
		base := c * m.Dim
		for d := 0; d < m.Dim; d++ {
			s += m.W[base+d] * float64(x[d])
		}
		logits[c] = s
		if s > maxLogit {
			maxLogit = s
		}
	}

	probs := make([]float64, numC)
	var sumExp, atkProb, benProb float64
	bestC := 0
	bestExp := -1.0
	var atkCount, benCount int
	for c := 0; c < numC; c++ {
		e := math.Exp(logits[c] - maxLogit)
		probs[c] = e
		sumExp += e
		if m.ClassIsAttack[c] {
			atkCount++
		} else {
			benCount++
		}
		if e > bestExp {
			bestExp = e
			bestC = c
		}
	}
	for c := 0; c < numC; c++ {
		probs[c] /= sumExp
		if m.ClassIsAttack[c] {
			atkProb += probs[c]
		} else {
			benProb += probs[c]
		}
	}

	var xNormSq, dot float64
	bestBase := bestC * m.Dim
	for d := 0; d < m.Dim; d++ {
		v := float64(x[d])
		xNormSq += v * v
		dot += v * m.Centroids[bestBase+d]
	}
	var cosSim float64
	if xNormSq > 1e-12 {
		cosSim = dot / math.Sqrt(xNormSq)
	}
	pred = MorphemeSidecarPrediction{
		TopClass:   m.Classes[bestC],
		IsAttack:   m.ClassIsAttack[bestC],
		AttackProb: atkProb,
		TopProb:    probs[bestC],
		CosSim:     cosSim,
	}

	mNames := morpheme.FeatureNames128()
	for d := 0; d < m.Dim; d++ {
		val := x[d]
		if math.Abs(float64(val)) < 1e-4 {
			continue
		}
		var wAtk, wBen float64
		for c := 0; c < numC; c++ {
			w := m.W[c*m.Dim+d]
			if m.ClassIsAttack[c] {
				if atkProb > 1e-6 {
					wAtk += (probs[c] / atkProb) * w
				} else if atkCount > 0 {
					wAtk += w / float64(atkCount)
				}
			} else {
				if benProb > 1e-6 {
					wBen += (probs[c] / benProb) * w
				} else if benCount > 0 {
					wBen += w / float64(benCount)
				}
			}
		}
		contrib := (wAtk - wBen) * float64(val)
		if math.Abs(contrib) < 1e-4 {
			continue
		}

		space, localDim, name := m.coordMeta(d, &mNames)
		// Skip opaque hash/sketch coordinates in white-box top drivers unless no white-box exists
		if sketchCoordPrefixPlan.MatchPrefixString(name) != 0 {
			continue
		}
		attr := SidecarFeatureAttribution{
			Dim:            localDim,
			Space:          space,
			Name:           name,
			Value:          val,
			LogOddsContrib: contrib,
			TopClassWeight: m.W[bestBase+d],
		}
		if contrib > 0 {
			attackPush = append(attackPush, attr)
		} else {
			benignPull = append(benignPull, attr)
		}
	}

	sortSidecarAttrDesc(attackPush)
	sortSidecarAttrAsc(benignPull)
	if topK > 0 && len(attackPush) > topK {
		attackPush = attackPush[:topK]
	}
	if topK > 0 && len(benignPull) > topK {
		benignPull = benignPull[:topK]
	}
	return pred, attackPush, benignPull
}

// Coordinate resolves a model input back to its original named vector
// and offset. Missing representations and out-of-range offsets are not
// coordinates. The lookup does not require inference or a source field.
func (m *MorphemeSidecarModel) Coordinate(offset int) (space string, index int, name string, ok bool) {
	if m == nil || m.Rep > RepFusedCore || offset < 0 || offset >= m.Rep.Dim() {
		return "", -1, "", false
	}
	names := morpheme.FeatureNames128()
	space, index, name = m.coordMeta(offset, &names)
	return space, index, name, true
}

func (m *MorphemeSidecarModel) coordMeta(d int, mNames *[morpheme.DimSemantic128]string) (space string, localDim int, name string) {
	switch m.Rep {
	case RepFusedPVec2x256, RepFusedCore:
		if d < DimPVec2x {
			nm, _, _ := PVec2xDimSpecName(d)
			return "PVec2x", d, nm
		}
		d -= DimPVec2x
		if m.Rep == RepFusedPVec2x256 {
			return "Semantic128", d, mNames[d]
		}
		fallthrough
	case RepSemanticCore:
		// Invert projectCore: affinity coordinates 64..73 were omitted.
		if d >= 64 {
			d += 74 - 64
		}
		return "Semantic128", d, mNames[d]
	case RepCompositeOnly:
		return "Semantic128", 32 + d, mNames[32+d]
	case RepTransitionMatrix:
		return "Semantic128", 80 + d, mNames[80+d]
	case RepCountSketch:
		return "Semantic128", 104 + d, mNames[104+d]
	default:
		if d < morpheme.DimSemantic128 {
			return "Semantic128", d, mNames[d]
		}
		return "Semantic", d, "dim"
	}
}

func sortSidecarAttrDesc(a []SidecarFeatureAttribution) {
	for i := 1; i < len(a); i++ {
		cur := a[i]
		j := i - 1
		for j >= 0 && a[j].LogOddsContrib < cur.LogOddsContrib {
			a[j+1] = a[j]
			j--
		}
		a[j+1] = cur
	}
}

func sortSidecarAttrAsc(a []SidecarFeatureAttribution) {
	for i := 1; i < len(a); i++ {
		cur := a[i]
		j := i - 1
		for j >= 0 && a[j].LogOddsContrib > cur.LogOddsContrib {
			a[j+1] = a[j]
			j--
		}
		a[j+1] = cur
	}
}

// BuildAuthorizedMorphemeTrainingSamples constructs the authorized training split from
// SecVec's built-in template-isolated BuildPayloadBenchmarkDataset() trainSet ONLY.
// Holdout samples are returned separately for leak-free evaluation.
func BuildAuthorizedMorphemeTrainingSamples() (train []AuthorizedMorphemeSample, holdout []AuthorizedMorphemeSample) {
	trainRaw, holdoutRaw := BuildPayloadBenchmarkDataset()
	train = make([]AuthorizedMorphemeSample, 0, len(trainRaw))
	for _, s := range trainRaw {
		meta := LookupClassMeta(s.Label)
		train = append(train, AuthorizedMorphemeSample{
			Payload:        append([]byte(nil), s.RawPayload...),
			Label:          s.Label,
			IsAttack:       meta.IsAttack,
			IsHardNegative: s.IsHardNegative,
			GroupKey:       s.GroupKey,
		})
	}
	holdout = make([]AuthorizedMorphemeSample, 0, len(holdoutRaw))
	for _, s := range holdoutRaw {
		meta := LookupClassMeta(s.Label)
		holdout = append(holdout, AuthorizedMorphemeSample{
			Payload:        append([]byte(nil), s.RawPayload...),
			Label:          s.Label,
			IsAttack:       meta.IsAttack,
			IsHardNegative: s.IsHardNegative,
			GroupKey:       s.GroupKey,
		})
	}
	return train, holdout
}
