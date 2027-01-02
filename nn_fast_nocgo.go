//go:build !cgo

package secvec

type cFastModel struct{ slabBytes int }

const hasCFastNN = false

func buildCFastModel(_ *Model) *cFastModel { return nil }

func (m *Model) predictBatchViaC(_ []PVec2x, _ []Prediction, _ []byte, _ []uintptr) {
	panic("cgo inference unavailable")
}

func (m *Model) predictKeyBatch(_ []PVec2x, _ []Prediction, _ [][]uint16) {
	panic("cgo inference unavailable")
}

type cFastVerdict struct {
	maxSim          float32
	maxProtoClass   int
	metricMaxSim    float32
	activeMask      int
	winIdx          int
	winScore        float32
	winSim          float32
	bestBenignIdx   int
	bestBenignScore float32
	bestBenignSim   float32
	atkMass         float64
	lexicalAttack   float32
}

func (cm *cFastModel) runCFusedFastVerdict(_ []float32, _ int, _ []byte, _ *[64]float32) (cFastVerdict, bool) {
	return cFastVerdict{}, false
}

func (cm *cFastModel) runCFusedObserved(_ []float32, _ int, _ *lexicalSignal, _ *[64]float32, _ *familyTrace, _ []ClassEntry) (cFastVerdict, bool) {
	return cFastVerdict{}, false
}

func (cm *cFastModel) runCFusedInfer(
	_ []float32,
	_ []float32,
	_ []int32,
	_, _ []float64, _, _ bool,
) (float32, int, float32, int) {
	return 0, 0, -1, 0
}

type v3TrainParams struct {
	SampleWeights            []float32
	D, R, H1, H2, CNum, SubK int
	CosScale, CosAlpha       float32
	ArcMargin, LogitAdjTau   float32
	LabelSmooth, FocalGamma  float32
	HardNegBoost, MatWeight  float32
	DistillAlpha, DistillT   float32

	ClassW         []float32
	LogPrior       []float32
	IsAttack       []uint8
	ConfusePenalty []float32

	CrossV, CrossU, CrossB []float32
	W1, B1, W2, B2, W3, B3 []float32
	SubUnit                []float32
}

type v3TrainGrads struct {
	GCrossV, GCrossU, GCrossB []float32
	GW1, GB1, GW2, GB2        []float32
	GW3, GB3, GSub            []float32
}

func runCV3ForwardBatch(
	N, D, R, H1, H2, CNum, SubK int,
	cosScale, cosAlpha, temperature float32,
	X, crossV, crossU, crossB, W1, B1, W2, B2, W3, B3, subUnit, outProbs []float32,
) {
	v3 := &deepHeadV3{
		InputDim: D, CrossRank: R, Hidden1: H1, Hidden2: H2, OutClasses: CNum, SubCenters: SubK,
		CosScale: cosScale, CosAlpha: cosAlpha,
		CrossV: crossV, CrossU: crossU, CrossB: crossB,
		W1: W1, B1: B1, W2: W2, B2: B2, W3: W3, B3: B3, SubUnit: subUnit,
	}
	logits := make([]float64, CNum)
	for i := 0; i < N; i++ {
		v3.forwardPureGo(X[i*D:(i+1)*D], logits)
		dst := outProbs[i*CNum : (i+1)*CNum]
		if temperature <= 0 {
			for c := 0; c < CNum; c++ {
				dst[c] = float32(logits[c])
			}
			continue
		}
		softmaxIntoFloat32(dst, logits, float64(temperature))
	}
}

func runCV3TrainChunk(
	p *v3TrainParams,
	g *v3TrainGrads,
	sampleIdxs []int32,
	allX []float32,
	allTargets []int32,
	allHardNeg []uint8,
	allSoftTargets []float32,
) {
	runGoV3TrainChunk(p, g, sampleIdxs, allX, allTargets, allHardNeg, allSoftTargets)
}

func (*cFastModel) lexicalTables() LexicalTables { return LexicalTables{} }
