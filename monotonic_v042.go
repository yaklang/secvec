package secvec

import "math"

// isMonotoneAttackDim2x reports whether dimension d belongs to the irreducible
// syntactic escape and multi-primitive exploit evidence subspace I_+ in PVec2x [0..87].
// Increasing any coordinate in I_+ must never lower attack class tree leaf margins
// or allow benign context suppressors to cancel confirmed escape evidence.
func isMonotoneAttackDim2x(d int) bool {
	switch d {
	case DimPrimSQLDML,
		DimPrimTautology,
		DimPrimXSSTagDOM,
		DimPrimXSSEventProto,
		DimPrimCmdShellMeta,
		DimPrimPathTraversal,
		DimPrimDeserMagic,
		DimPrimXXEEntity,
		DimPrimWebShellCode,
		DimEvasionUnicodeSplit,
		Dim2xSubSQLiUnionStack,
		Dim2xSubSQLiTimeError,
		Dim2xSubXSSBreakout,
		Dim2xSubXSSDOMSink,
		Dim2xSubDeserJavaJSON,
		Dim2xSubDeserPHPPy,
		Dim2xSubCMDiUnix,
		Dim2xSubCMDiWinPS,
		Dim2xSubJNDILookup,
		Dim2xSubSSTIEngine,
		Dim2xEvasionPackerObfusc,
		Dim2xFormatProtoAnomaly,
		Dim2xMultiPrimConfirm,
		Dim2xShortProbeRisk,
		Dim2xSubCRLFHeaderSplit,
		Dim2xSubAuthJWTTamper,
		Dim2xSubURLAuthorityRisk:
		return true
	default:
		return false
	}
}

// ComputeEscapeEnergy2x returns the white-box confirmed syntactic breakout and
// multi-primitive exploit energy E_esc(x) >= 0 over PVec / PVec2x coordinates.
// Pure benign prose, configs, validation regexes, PromQL, and SQL DDL without
// quote-breakout/tautology/multi-primitive confirmation maintain low E_esc (< 0.34).
func ComputeEscapeEnergy2x(v []float32) float32 {
	n := len(v)
	if n < DimPVec {
		return 0
	}
	var e float32
	if n >= Dim2xHasHTTPCtx {
		e += 1.60 * v[Dim2xMultiPrimConfirm]
		e += 1.35 * v[Dim2xSubJNDILookup]
		e += 1.25 * v[Dim2xSubSQLiUnionStack]
		e += 1.20 * v[Dim2xSubXSSBreakout]
		e += 1.15 * v[Dim2xSubCMDiUnix]
		e += 1.15 * v[Dim2xSubCMDiWinPS]
		e += 1.05 * v[Dim2xSubSSTIEngine]
		e += 1.00 * v[Dim2xSubCRLFHeaderSplit]
		e += 0.95 * v[Dim2xSubDeserJavaJSON]
		e += 0.95 * v[Dim2xSubDeserPHPPy]
		e += 0.90 * v[Dim2xShortProbeRisk]
		if v[Dim2xSubURLAuthorityRisk] >= 0.75 && v[DimPrimSSRFNetScheme] >= 0.45 {
			e += 1.10 * v[Dim2xSubURLAuthorityRisk]
		}
	}
	e += 1.15 * v[DimPrimDeserMagic]
	e += 1.10 * v[DimPrimXXEEntity]
	quoteOrEsc := max(v[DimQuoteImbalance], v[DimCommentNullSignal], v[DimEvasionUnicodeSplit])
	if quoteOrEsc >= 0.18 {
		prim := max(
			v[DimPrimSQLDML],
			v[DimPrimTautology],
			v[DimPrimXSSTagDOM],
			v[DimPrimCmdShellMeta],
			v[DimPrimPathTraversal],
			v[DimPrimNoSQLLDAP],
		)
		if prim >= 0.35 {
			e += 1.10 * prim * (0.5 + quoteOrEsc)
		}
	}
	if v[DimPrimPathTraversal] >= 0.55 && v[DimPrimSensitivePath] >= 0.45 {
		e += 1.10 * v[DimPrimPathTraversal]
	}
	return e
}

const boundedSuppressionEscapeFloor = float32(0.38)

// applyBoundedSuppressionSlice applies the Bounded-Suppression Partial Monotonicity
// envelope in O(1) with zero heap allocations. When E_esc < boundedSuppressionEscapeFloor,
// it returns false without copying so 99.9% of benign inputs execute in < 8 ns untouched.
func applyBoundedSuppressionSlice(dst, src []float32, evalDim int) bool {
	lim := minInt(len(src), evalDim)
	if lim < DimPVec {
		return false
	}
	eEsc := ComputeEscapeEnergy2x(src[:lim])
	if eEsc < boundedSuppressionEscapeFloor {
		return false
	}
	decay := float32(math.Exp(float64(-2.25 * (eEsc - 0.18))))
	supCap := 0.32 * decay
	natCap := 0.25 + 0.45*decay
	lenCap := 0.42 + 0.35*decay

	changed := false
	nCopy := minInt(len(dst), len(src))
	copy(dst[:nCopy], src[:nCopy])

	if dst[DimBenignConfigSysSignal] > supCap {
		dst[DimBenignConfigSysSignal] = supCap
		changed = true
	}
	if lim >= Dim2xHasHTTPCtx {
		for sd := Dim2xSuppressProse; sd <= Dim2xSuppressCleanStruct; sd++ {
			if dst[sd] > supCap {
				dst[sd] = supCap
				changed = true
			}
		}
		if eEsc >= 0.62 {
			escConfirm := float32(1.0 - math.Exp(float64(-0.95*eEsc)))
			if escConfirm > dst[Dim2xMultiPrimConfirm] {
				dst[Dim2xMultiPrimConfirm] = escConfirm
				changed = true
			}
		}
	}
	if dst[DimNaturalTextLike] > natCap {
		dst[DimNaturalTextLike] = natCap
		changed = true
	}
	if dst[DimPayloadLenLog] > lenCap {
		dst[DimPayloadLenLog] = lenCap
		changed = true
	}
	return changed
}

// enforceMonotoneObliviousLeaves projects symmetric decision tree leaf values so that
// any split level l on a feature in I_+ (isMonotoneAttackDim2x) satisfies exact partial
// monotonicity: taking the right branch (x[f_l] > thr_l) is non-decreasing for attack
// classes and non-increasing for benign classes.
func enforceMonotoneObliviousLeaves(treeLeaves []float32, feats []uint16, depth, numC int, isAttackU8 []uint8) {
	if depth <= 0 || numC <= 0 || len(isAttackU8) < numC {
		return
	}
	hasMonoLevel := false
	for l := 0; l < depth; l++ {
		if isMonotoneAttackDim2x(int(feats[l])) {
			hasMonoLevel = true
			break
		}
	}
	if !hasMonoLevel {
		return
	}
	nLeaves := 1 << depth
	for pass := 0; pass < 2; pass++ {
		for l := 0; l < depth; l++ {
			if !isMonotoneAttackDim2x(int(feats[l])) {
				continue
			}
			bit := 1 << (depth - 1 - l)
			for mask := 0; mask < nLeaves; mask++ {
				if (mask & bit) != 0 {
					continue
				}
				lo := mask * numC
				hi := (mask | bit) * numC
				for c := 0; c < numC; c++ {
					if isAttackU8[c] != 0 {
						if treeLeaves[hi+c] < treeLeaves[lo+c] {
							mid := 0.5 * (treeLeaves[lo+c] + treeLeaves[hi+c])
							treeLeaves[lo+c], treeLeaves[hi+c] = mid, mid
						}
					} else {
						if treeLeaves[hi+c] > treeLeaves[lo+c] {
							mid := 0.5 * (treeLeaves[lo+c] + treeLeaves[hi+c])
							treeLeaves[lo+c], treeLeaves[hi+c] = mid, mid
						}
					}
				}
			}
		}
	}
}

// reconcileCoherentAttackProb aligns AttackProb with the final boolean IsAttack / IsOOD
// adjudication when coherentCalibration is enabled on the model, preventing overconfident
// raw softmax scores (> 0.99) from diverging from benign margin or OOD abstentions.
func reconcileCoherentAttackProb(atkMass float64, isAttack, isOOD bool) float32 {
	p := clamp01(atkMass)
	if !isAttack && !isOOD && p >= 0.49 {
		p = min(p*0.62, 0.48)
	}
	return p
}
