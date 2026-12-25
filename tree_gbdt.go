package secvec

import (
	"math"
	"runtime"
	"sort"
	"sync"
)

// LexicalResidualProjector defines an optional pluggable sparse token-hash residual capacity interface
// for large-scale (300k-1M+) deployments that wish to attach domain-specific lexical hash tables
// alongside the fixed 64d/128d/256d Matryoshka vector contract without altering wire dimensions.
type LexicalResidualProjector interface {
	ProjectResidualLogits(rawPayload []byte, outLogits []float32)
}

// buildConfusionPenaltyMatrix constructs an asymmetric [numC * numC] logit repulsion matrix
// targeting historically confusable CWE families and high-risk benign hard-negative genres.
func buildConfusionPenaltyMatrix(labels []string, isAttackClass []bool, space SpaceKind, scale float32) []float32 {
	if scale <= 0 || len(labels) < 2 {
		return nil
	}
	numC := len(labels)
	idx := make(map[string]int, numC)
	for i, l := range labels {
		idx[l] = i
	}
	mat := make([]float32, numC*numC)
	hasAny := false
	setPair := func(trueCls, wrongCls string, w float32) {
		ti, ok1 := idx[trueCls]
		wi, ok2 := idx[wrongCls]
		if ok1 && ok2 && ti != wi && w > 0 {
			mat[ti*numC+wi] = w * scale
			hasAny = true
		}
	}

	if space == SpacePayload {
		// 1. OpenRedirect <-> SSRF / PathTraversal / XSS disambiguation
		setPair(ClassOpenRedirect, ClassSSRF, 1.85)
		setPair(ClassSSRF, ClassOpenRedirect, 1.10)
		setPair(ClassOpenRedirect, ClassPathTraversal, 1.25)
		setPair(ClassOpenRedirect, ClassXSS, 1.15)

		// 2. CMDi <-> PathTraversal / CodeWebShell / SSRF / SQLi disambiguation
		setPair(ClassCMDi, ClassPathTraversal, 2.35)
		setPair(ClassPathTraversal, ClassCMDi, 1.15)
		setPair(ClassCMDi, ClassCodeWebShell, 1.35)
		setPair(ClassCMDi, ClassSSRF, 1.45)
		setPair(ClassCMDi, ClassSQLi, 1.20)

		// 3. SSTI <-> CodeWebShell / Deserialization / JNDI disambiguation
		setPair(ClassSSTI, ClassCodeWebShell, 1.55)
		setPair(ClassCodeWebShell, ClassSSTI, 1.30)
		setPair(ClassDeserialization, ClassSSTI, 1.50)
		setPair(ClassSSTI, ClassDeserialization, 1.30)
		setPair(ClassDeserialization, ClassCodeWebShell, 1.25)

		// 4. XXE / NoSQLi / SQLi / PromptInjection boundaries
		setPair(ClassXXE, ClassXSS, 1.30)
		setPair(ClassXXE, ClassSQLi, 1.20)
		setPair(ClassNoSQLiLDAPi, ClassSQLi, 1.35)
		setPair(ClassNoSQLiLDAPi, ClassCMDi, 1.30)
		setPair(ClassPromptInjection, ClassSSTI, 1.25)

		// 5. Asymmetric Benign Hard-Negative Genre -> Attack barrier
		for _, benCls := range []string{
			ClassBenignCodeJS,
			ClassBenignMarkupDoc,
			ClassBenignNaturalText,
			ClassBenignStructured,
			ClassBenignConfigLog,
			ClassBenignRegexRule,
			ClassBenignURIPath,
		} {
			bi, ok := idx[benCls]
			if !ok {
				continue
			}
			pen := float32(1.10)
			if benCls == ClassBenignCodeJS || benCls == ClassBenignMarkupDoc {
				pen = 1.60
			} else if benCls == ClassBenignNaturalText {
				pen = 1.35
			}
			for c := 0; c < numC; c++ {
				if isAttackClass[c] {
					mat[bi*numC+c] = pen * scale
					hasAny = true
				}
			}
		}
	}

	if !hasAny {
		return nil
	}
	return mat
}

// computeAdaptiveMaxPrototypes scales per-class quality center capacity elastically for large corpora
// while keeping a minimum number of training examples per center.
func computeAdaptiveMaxPrototypes(classCount, totalSamples int, cfg TrainConfig) int {
	baseMax := cfg.PrototypesPerClass
	if baseMax <= 0 {
		if cfg.Space == SpacePayload {
			baseMax = 12
		} else {
			baseMax = 6
		}
	}
	adaptCap := cfg.AdaptiveMaxPrototypes
	if adaptCap <= 0 && totalSamples >= 80000 {
		adaptCap = 28
	}
	maxK := baseMax
	if adaptCap > baseMax && classCount > 1600 {
		// Smooth logarithmic capacity growth: +4 centers per doubling beyond 1600 samples/class
		extra := int(math.Floor(math.Log2(float64(classCount)/1600.0)*4.0 + 0.5))
		if extra > 0 {
			maxK = baseMax + extra
			if maxK > adaptCap {
				maxK = adaptCap
			}
		}
	}
	if cfg.ServerHighCapacity && totalSamples >= 80000 {
		maxK = max(maxK, min(128, classCount/256))
	}
	if classCount < maxK*3 {
		maxK = classCount / 3
		if maxK < 1 {
			maxK = 1
		}
	}
	return maxK
}

const maxTreeThresholds = 63 - 1 // Up to 63 histogram bins in the server profile.

// trainObliviousForestV3 fits a Matryoshka-partitioned ensemble of symmetric (oblivious) decision trees
// via 2nd-order Newton gradient boosting on top of DeepV3 raw logits.
// When D > 64 on SpacePayload, the first half of trees split strictly within [0..63] so Model.Downgrade(64)
// retains native symmetric tree residual gains without retraining.
func trainObliviousForestV3(
	v3 *deepHeadV3,
	allX []float32,
	allTargets []int32,
	allHardNeg []uint8,
	sampleWeights []float32,
	classW []float32,
	isAttackU8 []uint8,
	N, D, numC int,
	cfg TrainConfig,
) *obliviousForestV3 {
	return trainObliviousForestV3WithBase(v3, nil, allX, allTargets, allHardNeg, sampleWeights, classW, isAttackU8, N, D, numC, cfg)
}

func trainObliviousForestV3WithBase(
	v3 *deepHeadV3,
	baseForest *obliviousForestV3,
	allX []float32,
	allTargets []int32,
	allHardNeg []uint8,
	sampleWeights []float32,
	classW []float32,
	isAttackU8 []uint8,
	N, D, numC int,
	cfg TrainConfig,
) *obliviousForestV3 {
	if v3 == nil || N < 96 || numC < 2 || numC > 64 {
		return nil
	}
	numTrees := cfg.TreeCount
	if numTrees <= 0 {
		numTrees = 56
	}
	if N < 1024 {
		// Scale down gracefully on small unit-test datasets to prevent overfitting and keep tests <5ms
		scaled := N / 32
		if scaled < 8 {
			scaled = 8
		}
		if scaled < numTrees {
			numTrees = scaled
		}
	}
	depth := cfg.TreeDepth
	if depth <= 0 {
		depth = 5
	}
	if depth > 6 {
		depth = 6
	}
	if N < 512 && depth > 4 {
		depth = 4
	}
	eta := cfg.TreeShrinkage
	if eta <= 0 {
		eta = 0.11
	}
	l2Reg := float64(cfg.TreeL2Reg)
	if l2Reg <= 0 {
		l2Reg = 14.0
	}

	// 1. Precompute base DeepV3 logits across all N training samples in parallel
	logits := make([]float32, N*numC)
	nw := runtime.NumCPU()
	if nw > 8 {
		nw = 8
	}
	if nw < 1 || N < 1024 {
		nw = 1
	}
	var fwg sync.WaitGroup
	fwg.Add(nw)
	for w := 0; w < nw; w++ {
		s0 := (w * N) / nw
		s1 := ((w + 1) * N) / nw
		go func(a, b int) {
			defer fwg.Done()
			if a < b {
				runCV3ForwardBatch(
					b-a, D, v3.CrossRank, v3.Hidden1, v3.Hidden2, numC, v3.SubCenters,
					v3.CosScale, v3.CosAlpha, 0,
					allX[a*D:b*D], v3.CrossV, v3.CrossU, v3.CrossB,
					v3.W1, v3.B1, v3.W2, v3.B2, v3.W3, v3.B3, v3.SubUnit,
					logits[a*numC:b*numC],
				)
			}
		}(s0, s1)
	}
	fwg.Wait()
	if baseForest != nil {
		var tmp64 [64]float64
		for i := 0; i < N; i++ {
			lg := logits[i*numC : (i+1)*numC]
			for c := 0; c < numC; c++ {
				tmp64[c] = float64(lg[c])
			}
			baseForest.addLogitsPureGo(allX[i*D:(i+1)*D], D, tmp64[:numC])
			for c := 0; c < numC; c++ {
				lg[c] = float32(tmp64[c])
			}
		}
	}

	// Build per-feature quantile thresholds. The standard profile keeps 31 candidates.
	bins := 31
	if cfg.ServerHighCapacity {
		bins = maxTreeThresholds
	}
	var thrTable [DimPVec4x][maxTreeThresholds]float32
	var numThr [DimPVec4x]int
	binCols := make([][]uint8, D)
	activeFeats64 := make([]int, 0, DimPVec)
	activeFeatsHi := make([]int, 0, D)
	activeFeatsAll := make([]int, 0, D)

	minNNZ := 12
	if N < 256 {
		minNNZ = 4
	}
	maxSampleVals := 4096
	valBuf := make([]float32, 0, maxSampleVals)
	for d := 0; d < D; d++ {
		valBuf = valBuf[:0]
		nnz := 0
		stride := 1
		if N > maxSampleVals*2 {
			stride = N / maxSampleVals
		}
		for i := 0; i < N; i++ {
			v := allX[i*D+d]
			if v != 0 {
				nnz++
				if i%stride == 0 && len(valBuf) < maxSampleVals {
					valBuf = append(valBuf, v)
				}
			}
		}
		if nnz < minNNZ || len(valBuf) < 2 {
			continue
		}
		sort.Slice(valBuf, func(i, j int) bool { return valBuf[i] < valBuf[j] })

		var cands [maxTreeThresholds]float32
		nC := 0
		// Always include 0.0 threshold if feature is non-negative sparse
		if valBuf[0] > 0.001 {
			cands[nC] = 0.0005
			nC++
		}
		for q := 1; q <= bins && nC < bins; q++ {
			pos := (q * len(valBuf)) / (bins + 1)
			if pos >= len(valBuf) {
				pos = len(valBuf) - 1
			}
			v := valBuf[pos]
			if nC == 0 || v > cands[nC-1]+1e-4 {
				cands[nC] = v
				nC++
			}
		}
		if nC == 0 {
			continue
		}
		thrTable[d] = cands
		numThr[d] = nC
		col := make([]uint8, N)
		thSlice := cands[:nC]
		for i := 0; i < N; i++ {
			v := allX[i*D+d]
			b := uint8(0)
			for b < uint8(nC) && v > thSlice[b] {
				b++
			}
			col[i] = b
		}
		binCols[d] = col
		if d < DimPVec {
			activeFeats64 = append(activeFeats64, d)
		} else {
			activeFeatsHi = append(activeFeatsHi, d)
		}
		activeFeatsAll = append(activeFeatsAll, d)
	}
	if len(activeFeatsAll) == 0 {
		return nil
	}

	numLeaves := 1 << uint(depth)
	outFeat := make([]uint16, numTrees*depth)
	outThr := make([]float32, numTrees*depth)
	outLeaves := make([]float32, numTrees*numLeaves*numC)

	// Class-balanced per-sample weight for GBDT: rebalance long-tail classes (e.g. 283 vs 10,246 samples)
	// so large hard-negative genres (BenignCodeJS) only push back against Attack classes where needed
	// without overwhelming small benign or long-tail attack classes.
	clsCnt := make([]int, numC)
	for i := 0; i < N; i++ {
		clsCnt[allTargets[i]]++
	}
	balClassW := make([]float32, numC)
	var sumBW float64
	for c := 0; c < numC; c++ {
		if clsCnt[c] > 0 {
			bw := 1.0 / math.Pow(float64(clsCnt[c]), 0.72)
			balClassW[c] = float32(bw)
			sumBW += bw
		}
	}
	meanBW := sumBW / float64(numC)
	for c := 0; c < numC; c++ {
		if meanBW > 0 && balClassW[c] > 0 {
			v := float64(balClassW[c]) / meanBW
			if v < 0.35 {
				v = 0.35
			} else if v > 2.80 {
				v = 2.80
			}
			balClassW[c] = float32(v)
		} else {
			balClassW[c] = 1.0
		}
	}

	baseSampleW := make([]float32, N)
	for i := 0; i < N; i++ {
		y := allTargets[i]
		w := balClassW[y] * sampleWeights[i]
		if isAttackU8[y] == 0 && allHardNeg[i] != 0 {
			w *= 1.25
		}
		baseSampleW[i] = w
	}

	const cStride = 64
	maxGOSS := 8192
	if N < maxGOSS {
		maxGOSS = N
	}
	subIdx := make([]int32, 0, maxGOSS)
	subScale := make([]float32, 0, maxGOSS)
	hardPool := make([]int32, 0, N/2+64)
	easyPool := make([]int32, 0, N)
	pyArr := make([]float32, N)

	subG := make([]float32, maxGOSS*cStride)
	subH := make([]float32, maxGOSS*cStride)
	subNode := make([]uint8, maxGOSS)

	type workerHistBuf struct {
		histG   [][cStride]float32
		histH   [][cStride]float32
		histCnt []int32
		bestD   int
		bestQ   int
		bestVal float64
	}
	wBufs := make([]workerHistBuf, nw)
	stride := bins + 1
	for i := range wBufs {
		rows := (1 << (depth - 1)) * stride
		wBufs[i].histG = make([][cStride]float32, rows)
		wBufs[i].histH = make([][cStride]float32, rows)
		wBufs[i].histCnt = make([]int32, rows)
	}

	minLeafCnt := int32(10)
	if N < 1024 {
		minLeafCnt = 3
	}
	rng := splitMix64{state: cfg.Seed ^ 0x7733aa11}

	var nodeTotG [32][cStride]float64
	var nodeTotH [32][cStride]float64
	var nodeBaseScore [32]float64
	var nodeTotCnt [32]int32

	fullLeafG := make([]float64, numLeaves*numC)
	fullLeafH := make([]float64, numLeaves*numC)
	fullLeafCnt := make([]int32, numLeaves)
	allProbs := make([]float32, N*numC)

	matPrefixTrees := 0
	if D > DimPVec && cfg.Space == SpacePayload && len(activeFeats64) >= 4 {
		matPrefixTrees = numTrees / 2
	}

	for t := 0; t < numTrees; t++ {
		// 3a. Parallel softmax & GOSS hardness score across all N samples
		var pwg sync.WaitGroup
		pwg.Add(nw)
		for w := 0; w < nw; w++ {
			s0 := (w * N) / nw
			s1 := ((w + 1) * N) / nw
			go func(a, b int) {
				defer pwg.Done()
				for i := a; i < b; i++ {
					lg := logits[i*numC : (i+1)*numC]
					pr := allProbs[i*numC : (i+1)*numC]
					maxL := float32(-1e30)
					for c := 0; c < numC; c++ {
						if lg[c] > maxL {
							maxL = lg[c]
						}
					}
					var sumE float32
					for c := 0; c < numC; c++ {
						e := float32(math.Exp(float64(lg[c] - maxL)))
						pr[c] = e
						sumE += e
					}
					invS := float32(1.0) / sumE
					for c := 0; c < numC; c++ {
						pr[c] *= invS
					}
					pyArr[i] = pr[allTargets[i]]
				}
			}(s0, s1)
		}
		pwg.Wait()

		// 3b. GOSS subset construction: keep boundary / hard-negative points + up-weighted interior sample
		subIdx = subIdx[:0]
		subScale = subScale[:0]
		if N <= maxGOSS {
			for i := 0; i < N; i++ {
				subIdx = append(subIdx, int32(i))
				subScale = append(subScale, 1.0)
			}
		} else {
			hardPool = hardPool[:0]
			easyPool = easyPool[:0]
			for i := 0; i < N; i++ {
				if pyArr[i] < 0.965 || allHardNeg[i] != 0 {
					hardPool = append(hardPool, int32(i))
				} else {
					easyPool = append(easyPool, int32(i))
				}
			}
			hardBudget := (maxGOSS * 3) / 4
			if len(hardPool) <= hardBudget {
				for _, idx := range hardPool {
					subIdx = append(subIdx, idx)
					subScale = append(subScale, 1.0)
				}
			} else {
				hScale := float32(len(hardPool)) / float32(hardBudget)
				off := int(rng.next() % uint64(len(hardPool)))
				for k := 0; k < hardBudget; k++ {
					pos := (off + (k*len(hardPool))/hardBudget) % len(hardPool)
					subIdx = append(subIdx, hardPool[pos])
					subScale = append(subScale, hScale)
				}
			}
			easyBudget := maxGOSS - len(subIdx)
			if easyBudget > 0 && len(easyPool) > 0 {
				if len(easyPool) <= easyBudget {
					for _, idx := range easyPool {
						subIdx = append(subIdx, idx)
						subScale = append(subScale, 1.0)
					}
				} else {
					eScale := float32(len(easyPool)) / float32(easyBudget)
					off := int(rng.next() % uint64(len(easyPool)))
					for k := 0; k < easyBudget; k++ {
						pos := (off + (k*len(easyPool))/easyBudget) % len(easyPool)
						subIdx = append(subIdx, easyPool[pos])
						subScale = append(subScale, eScale)
					}
				}
			}
		}

		M := len(subIdx)
		for m := 0; m < M; m++ {
			i := int(subIdx[m])
			y := int(allTargets[i])
			w := baseSampleW[i] * subScale[m]
			pr := allProbs[i*numC : (i+1)*numC]
			gRow := subG[m*cStride : m*cStride+numC]
			hRow := subH[m*cStride : m*cStride+numC]
			for c := 0; c < numC; c++ {
				pc := pr[c]
				tgt := float32(0)
				if c == y {
					tgt = 1.0
				}
				gRow[c] = w * (pc - tgt)
				hc := pc * (1.0 - pc)
				if hc < 1e-4 {
					hc = 1e-4
				}
				hRow[c] = w * hc
			}
			subNode[m] = 0
		}

		baseCandFeats := activeFeatsAll
		if t < matPrefixTrees {
			baseCandFeats = activeFeats64
		}

		// 3c. Fit Depth symmetric levels
		for l := 0; l < depth; l++ {
			candFeats := baseCandFeats
			numNodes := 1 << uint(l)
			for nd := 0; nd < numNodes; nd++ {
				nodeTotCnt[nd] = 0
				for c := 0; c < numC; c++ {
					nodeTotG[nd][c] = 0
					nodeTotH[nd][c] = 0
				}
			}
			for m := 0; m < M; m++ {
				nd := int(subNode[m])
				nodeTotCnt[nd]++
				gRow := subG[m*cStride : m*cStride+numC]
				hRow := subH[m*cStride : m*cStride+numC]
				for c := 0; c < numC; c++ {
					nodeTotG[nd][c] += float64(gRow[c])
					nodeTotH[nd][c] += float64(hRow[c])
				}
			}
			for nd := 0; nd < numNodes; nd++ {
				var sc float64
				for c := 0; c < numC; c++ {
					g := nodeTotG[nd][c]
					sc += (g * g) / (nodeTotH[nd][c] + l2Reg)
				}
				nodeBaseScore[nd] = sc
			}

			// Parallel feature histogram scan across candFeats
			effW := nw
			if len(candFeats) < effW {
				effW = len(candFeats)
			}
			var swg sync.WaitGroup
			swg.Add(effW)
			for w := 0; w < effW; w++ {
				f0 := (w * len(candFeats)) / effW
				f1 := ((w + 1) * len(candFeats)) / effW
				go func(wi, a, b int) {
					defer swg.Done()
					wb := &wBufs[wi]
					wb.bestD = -1
					wb.bestQ = -1
					wb.bestVal = 0.0

					var leftG [cStride]float64
					var leftH [cStride]float64

					for fi := a; fi < b; fi++ {
						d := candFeats[fi]
						nQ := numThr[d]
						if nQ <= 0 {
							continue
						}
						nBins := nQ + 1
						for nd := 0; nd < numNodes; nd++ {
							for bn := 0; bn < nBins; bn++ {
								wb.histCnt[nd*stride+bn] = 0
								clear(wb.histG[nd*stride+bn][:numC])
								clear(wb.histH[nd*stride+bn][:numC])
							}
						}
						bCol := binCols[d]
						for m := 0; m < M; m++ {
							nd := int(subNode[m])
							bn := int(bCol[subIdx[m]])
							wb.histCnt[nd*stride+bn]++
							hg := wb.histG[nd*stride+bn][:numC]
							hh := wb.histH[nd*stride+bn][:numC]
							sg := subG[m*cStride : m*cStride+numC]
							sh := subH[m*cStride : m*cStride+numC]
							for c := 0; c < numC; c++ {
								hg[c] += sg[c]
								hh[c] += sh[c]
							}
						}

						// Prefix-sum across thresholds q in [0..nQ-1] per node
						var gainByQ [maxTreeThresholds]float64
						var validByQ [maxTreeThresholds]bool
						for nd := 0; nd < numNodes; nd++ {
							totCnt := nodeTotCnt[nd]
							if totCnt < minLeafCnt*2 {
								continue
							}
							var lCnt int32
							clear(leftG[:numC])
							clear(leftH[:numC])
							baseSc := nodeBaseScore[nd]
							totG := nodeTotG[nd][:numC]
							totH := nodeTotH[nd][:numC]

							for q := 0; q < nQ; q++ {
								lCnt += wb.histCnt[nd*stride+q]
								rCnt := totCnt - lCnt
								hg := wb.histG[nd*stride+q][:numC]
								hh := wb.histH[nd*stride+q][:numC]
								for c := 0; c < numC; c++ {
									leftG[c] += float64(hg[c])
									leftH[c] += float64(hh[c])
								}
								if lCnt < minLeafCnt || rCnt < minLeafCnt {
									continue
								}
								validByQ[q] = true
								var splitSc float64
								for c := 0; c < numC; c++ {
									lgc, lhc := leftG[c], leftH[c]
									rgc, rhc := totG[c]-lgc, totH[c]-lhc
									splitSc += (lgc*lgc)/(lhc+l2Reg) + (rgc*rgc)/(rhc+l2Reg)
								}
								gain := splitSc - baseSc
								if gain > 0 {
									gainByQ[q] += gain
								}
							}
						}

						for q := 0; q < nQ; q++ {
							if validByQ[q] && gainByQ[q] > wb.bestVal {
								wb.bestVal = gainByQ[q]
								wb.bestD = d
								wb.bestQ = q
							}
						}
					}
				}(w, f0, f1)
			}
			swg.Wait()

			winD, winQ := -1, -1
			winGain := 0.0
			for w := 0; w < effW; w++ {
				if wBufs[w].bestD >= 0 && wBufs[w].bestVal > winGain {
					winGain = wBufs[w].bestVal
					winD = wBufs[w].bestD
					winQ = wBufs[w].bestQ
				}
			}
			if winD < 0 {
				// Fallback split on first candidate feature median so level depth stays uniform
				winD = candFeats[l%len(candFeats)]
				winQ = numThr[winD] / 2
			}
			thrVal := thrTable[winD][winQ]
			outFeat[t*depth+l] = uint16(winD)
			outThr[t*depth+l] = thrVal

			bCol := binCols[winD]
			uWinQ := uint8(winQ)
			for m := 0; m < M; m++ {
				bit := uint8(0)
				if bCol[subIdx[m]] > uWinQ {
					bit = 1
				}
				subNode[m] = (subNode[m] << 1) | bit
			}
		}

		// 3d. Exact full-dataset Newton leaf estimation across all N samples & logit residual update
		clear(fullLeafG)
		clear(fullLeafH)
		clear(fullLeafCnt)
		tFeats := outFeat[t*depth : (t+1)*depth]
		tThrs := outThr[t*depth : (t+1)*depth]

		for i := 0; i < N; i++ {
			leaf := 0
			xi := allX[i*D : (i+1)*D]
			for l := 0; l < depth; l++ {
				bit := 0
				if xi[tFeats[l]] > tThrs[l] {
					bit = 1
				}
				leaf = (leaf << 1) | bit
			}
			fullLeafCnt[leaf]++
			y := int(allTargets[i])
			w := float64(baseSampleW[i])
			pr := allProbs[i*numC : (i+1)*numC]
			lgOff := leaf * numC
			for c := 0; c < numC; c++ {
				pc := float64(pr[c])
				tgt := 0.0
				if c == y {
					tgt = 1.0
				}
				fullLeafG[lgOff+c] += w * (pc - tgt)
				hc := pc * (1.0 - pc)
				if hc < 1e-4 {
					hc = 1e-4
				}
				fullLeafH[lgOff+c] += w * hc
			}
		}

		treeLeafBase := t * numLeaves * numC
		for lf := 0; lf < numLeaves; lf++ {
			dst := outLeaves[treeLeafBase+lf*numC : treeLeafBase+(lf+1)*numC]
			if fullLeafCnt[lf] < 2 {
				continue
			}
			var meanStep float64
			var rawStep [64]float64
			for c := 0; c < numC; c++ {
				st := -fullLeafG[lf*numC+c] / (fullLeafH[lf*numC+c] + l2Reg)
				if st > 0.75 {
					st = 0.75
				} else if st < -0.75 {
					st = -0.75
				}
				rawStep[c] = st
				meanStep += st
			}
			meanStep /= float64(numC)
			for c := 0; c < numC; c++ {
				val := float32((rawStep[c] - meanStep) * float64(eta))
				if val > -5e-4 && val < 5e-4 {
					val = 0
				}
				dst[c] = val
			}
		}
		if cfg.MonotonicAttackTrees {
			enforceMonotoneObliviousLeaves(outLeaves[treeLeafBase:treeLeafBase+numLeaves*numC], tFeats, depth, numC, isAttackU8)
		}

		// Update running logits[0..N*numC) in parallel for next boosting round
		var uwg sync.WaitGroup
		uwg.Add(nw)
		for w := 0; w < nw; w++ {
			s0 := (w * N) / nw
			s1 := ((w + 1) * N) / nw
			go func(a, b int) {
				defer uwg.Done()
				for i := a; i < b; i++ {
					leaf := 0
					xi := allX[i*D : (i+1)*D]
					for l := 0; l < depth; l++ {
						bit := 0
						if xi[tFeats[l]] > tThrs[l] {
							bit = 1
						}
						leaf = (leaf << 1) | bit
					}
					lv := outLeaves[treeLeafBase+leaf*numC : treeLeafBase+(leaf+1)*numC]
					lg := logits[i*numC : (i+1)*numC]
					for c := 0; c < numC; c++ {
						lg[c] += lv[c]
					}
				}
			}(s0, s1)
		}
		uwg.Wait()
	}

	return &obliviousForestV3{
		NumTrees:   numTrees,
		Depth:      depth,
		OutClasses: numC,
		FeatIdx:    outFeat,
		Thresholds: outThr,
		LeafValues: outLeaves,
	}
}

func calibrateTemperatureV3WithTrees(v3 *deepHeadV3, forest *obliviousForestV3, allX []float32, allTargets []int32, N int) float32 {
	if v3 == nil || N <= 0 {
		return 1.0
	}
	if forest == nil || forest.NumTrees <= 0 {
		return calibrateTemperatureV3(v3, allX, allTargets, N)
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
	var tmp64 [64]float64
	for i := 0; i < maxCal; i++ {
		lg := rawLogits[i*C : (i+1)*C]
		for c := 0; c < C; c++ {
			tmp64[c] = float64(lg[c])
		}
		forest.addLogitsPureGo(calX[i*D:(i+1)*D], D, tmp64[:C])
		for c := 0; c < C; c++ {
			lg[c] = float32(tmp64[c])
		}
	}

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

// RefineResidualTrees freezes DeepV3, existing oblivious trees, and any attached lexical head,
// appends extraTrees Newton-boosted symmetric residual trees fitted on samples, and merges any
// novel guard prototypes (cosine < 0.945) without disturbing existing decision boundaries.
func (base *Model) RefineResidualTrees(samples []Sample, extraTrees int, shrinkage float32) *Model {
	if base == nil || base.DeepV3 == nil || base.TreeV3 == nil || extraTrees <= 0 || len(samples) < 96 {
		return base.Clone()
	}
	m := base.Clone()
	D := m.effectiveDim()
	numC := len(m.Classes)
	clsIdx := make(map[string]int, numC)
	labels := make([]string, numC)
	isAtkBool := make([]bool, numC)
	isAtkU8 := make([]uint8, numC)
	classW := make([]float32, numC)
	for i, c := range m.Classes {
		clsIdx[c.Meta.Name] = i
		labels[i] = c.Meta.Name
		isAtkBool[i] = c.Meta.IsAttack
		if c.Meta.IsAttack {
			isAtkU8[i] = 1
		}
		classW[i] = 1.0
	}
	var allX []float32
	var allY []int32
	var allHN []uint8
	var sW []float32
	var uBuf, xBuf [DimPVec4x]float32
	for i := range samples {
		if samples[i].LexicalOnly {
			continue
		}
		ci, ok := clsIdx[samples[i].Label]
		if !ok {
			continue
		}
		rv := samples[i].inputVector()
		var raw [DimPVec4x]float32
		copy(raw[:D], rv[:minInt(len(rv), D)])
		if m.boundedSuppression && m.Space == SpacePayload {
			applyBoundedSuppressionSlice(raw[:D], raw[:D], D)
		}
		TierUnitInto(uBuf[:D], raw[:D])
		prepareMLPInputInto(xBuf[:D], raw[:D], uBuf[:D], m.Space)
		allX = append(allX, xBuf[:D]...)
		allY = append(allY, int32(ci))
		var hn uint8
		if samples[i].IsHardNegative {
			hn = 1
		}
		allHN = append(allHN, hn)
		w := samples[i].Weight
		if w <= 0 {
			w = 1.0
		}
		sW = append(sW, w)
		if samples[i].GroupKey == "synthetic:live_soak_morphology" {
			uc := make([]float32, D)
			copy(uc, uBuf[:D])
			rm := make([]float32, D)
			copy(rm, raw[:D])
			bestCos := float32(-1)
			for pi := range m.Classes[ci].Prototypes {
				cSim := protoBlockCosine(m.Classes[ci].Prototypes[pi].UnitCenter, uc, m.FeatureWeights, D)
				if cSim > bestCos {
					bestCos = cSim
				}
			}
			if bestCos < 0.965 && len(m.Classes[ci].Prototypes) < 16 {
				m.Classes[ci].Prototypes = append(m.Classes[ci].Prototypes, Prototype{
					UnitCenter: uc,
					RawMean:    rm,
					RadiusP95:  0.08,
					Count:      8,
				})
			}
		}
	}
	N := len(allY)
	cfg := DefaultTrainConfig(m.Space)
	cfg.InputDim = D
	cfg.BoundedSuppression = m.boundedSuppression
	cfg.MonotonicAttackTrees = m.boundedSuppression
	cfg.CoherentCalibration = m.coherentCalibration
	cfg.TreeCount = extraTrees
	cfg.TreeDepth = m.TreeV3.Depth
	cfg.TreeShrinkage = shrinkage
	cfg.TreeL2Reg = 12.0
	cfg.HardNegBoost = 3.2
	cfg.ConfusionRepulsion = 0.35
	extra := trainObliviousForestV3WithBase(m.DeepV3, m.TreeV3, allX, allY, allHN, sW, classW, isAtkU8, N, D, numC, cfg)
	if extra != nil && extra.NumTrees > 0 {
		m.TreeV3.NumTrees += extra.NumTrees
		m.TreeV3.FeatIdx = append(append([]uint16(nil), m.TreeV3.FeatIdx...), extra.FeatIdx...)
		m.TreeV3.Thresholds = append(append([]float32(nil), m.TreeV3.Thresholds...), extra.Thresholds...)
		m.TreeV3.LeafValues = append(append([]float32(nil), m.TreeV3.LeafValues...), extra.LeafValues...)
		if m.vectorCal != nil && !m.vectorCal.Arithmetic {
			m.vectorCal.Temp = m.MLPTemp
			m.vectorCal.Bias = append([]float32(nil), m.TreeV3.ClassBias...)
		}
	}
	m.refreshProtoNormCache()
	return m
}
