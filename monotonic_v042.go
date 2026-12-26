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
			v[DimPrimXSSEventProto],
			v[DimPrimCmdShellMeta],
			v[DimPrimCmdBinOS],
			v[DimPrimPathTraversal],
			v[DimPrimNoSQLLDAP],
			v[DimPrimWebShellCode],
			v[DimPrimTemplateExpr],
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

const boundedSuppressionEscapeFloor = float32(0.75)

// hasConfirmedBreakoutForSuppression ensures wrapper-suppressor clamping only activates
// on genuine multi-primitive or high-certainty breakout injections, never on multi-line
// BenignCrawlerBot headers (CRLF alone), binary archives (ustar), or SafeURI adtags.
func hasConfirmedBreakoutForSuppression(src []float32, lim int) bool {
	if lim < Dim2xHasHTTPCtx {
		return false
	}
	if src[Dim2xSuppressSafeURI] >= 0.35 {
		return false
	}
	if src[Dim2xSubJNDILookup] >= 0.65 || src[Dim2xSubSQLiUnionStack] >= 0.68 || src[Dim2xSubXSSBreakout] >= 0.68 {
		return true
	}
	if max(src[Dim2xSubCMDiUnix], src[Dim2xSubCMDiWinPS]) >= 0.68 && src[DimPrimCmdShellMeta] >= 0.55 {
		return true
	}
	return src[Dim2xMultiPrimConfirm] >= 0.58 &&
		(src[DimPrimSQLDML] >= 0.45 || src[DimPrimXSSTagDOM] >= 0.45 || src[DimPrimCmdShellMeta] >= 0.45 ||
			src[DimPrimXXEEntity] >= 0.50 || src[DimPrimDeserMagic] >= 0.55)
}

// applyBoundedSuppressionSlice applies the Bounded-Suppression Partial Monotonicity
// envelope in O(1) with zero heap allocations. When E_esc < boundedSuppressionEscapeFloor
// or no confirmed breakout primitive is present, it returns false without copying so
// 99.9%+ of benign inputs execute in < 8 ns completely untouched.
func applyBoundedSuppressionSlice(dst, src []float32, evalDim int) bool {
	lim := minInt(len(src), evalDim)
	if lim < Dim2xHasHTTPCtx || !hasConfirmedBreakoutForSuppression(src, lim) {
		return false
	}
	eEsc := ComputeEscapeEnergy2x(src[:lim])
	if eEsc < boundedSuppressionEscapeFloor {
		return false
	}
	decay := float32(math.Exp(float64(-2.0 * (eEsc - 0.55))))
	supCap := 0.32 * decay
	natCap := 0.25 + 0.45*decay

	changed := false
	nCopy := minInt(len(dst), len(src))
	copy(dst[:nCopy], src[:nCopy])

	for _, sd := range [...]int{Dim2xSuppressProse, Dim2xSuppressArticleHTML, Dim2xSuppressSourceCode, Dim2xSuppressMinifiedJS} {
		if dst[sd] > supCap {
			dst[sd] = supCap
			changed = true
		}
	}
	if src[Dim2xMultiPrimConfirm] >= 0.68 && dst[DimBenignConfigSysSignal] > supCap {
		dst[DimBenignConfigSysSignal] = supCap
		changed = true
	}
	if dst[DimNaturalTextLike] > natCap {
		dst[DimNaturalTextLike] = natCap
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

// SetV042ArchitectureFlags configures Bounded-Suppression escape-energy clamping
// and Coherent Tri-State AttackProb calibration on a loaded or refined Model.
func (m *Model) SetV042ArchitectureFlags(boundedSuppression, coherentCalibration bool) {
	if m == nil {
		return
	}
	m.boundedSuppression = boundedSuppression && m.Space == SpacePayload
	m.coherentCalibration = coherentCalibration
}

func hasMagicB64OrSerLead(raw []byte) bool {
	if len(raw) < 4 {
		return false
	}
	c0 := raw[0] | 32
	if c0 == 'e' && (raw[1]|32) == 'y' && (raw[2]|32) == 'j' {
		return true
	}
	if c0 == 'r' && (raw[1]|32) == 'o' && raw[2] == '0' && (raw[3]|32) == 'a' {
		return true
	}
	if c0 == 'g' && (raw[1]|32) == 'a' && (raw[2]|32) == 's' && (raw[3]|32) == 'v' {
		return true
	}
	if c0 == 'a' && (raw[1]|32) == 'c' {
		if (raw[2]|32) == 'e' && (raw[3]|32) == 'd' {
			return true
		}
		if len(raw) >= 5 && (raw[2] == ' ' || raw[2] == '-' || raw[2] == ':') && (raw[3]|32) == 'e' && (raw[4]|32) == 'd' {
			return true
		}
	}
	return false
}
