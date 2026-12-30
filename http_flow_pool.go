package secvec

// httpFlowMoments holds the unsuppressed upstream payload selected by
// maximum margin, plus independent eligible maxima. Even when a public
// slot describes just a value, pooling uses the trained assignment view.
type httpFlowMoments struct {
	chosen            [88]float32
	primitive         [24]float32
	subtype           [12]float32
	confirmation      [Dim2xSubURLAuthorityRisk - Dim2xMultiPrimConfirm + 1]float32
	count, anomalous  int
	maxAttack, margin float32
	eligible          bool
}

func (p *httpFlowMoments) accept(src *PVec2x) {
	v2 := *src
	applyBoundedSuppressionSlice(v2[:88], src[:88], 88)
	pv := &v2
	pAtk := maxParamSlotAttack(&v2)
	var maxSupp float32
	if pv[DimPrimPromptInj] < 0.45 {
		for d := Dim2xSuppressProse; d <= Dim2xSuppressCleanStruct; d++ {
			if src[d] > maxSupp {
				maxSupp = src[d]
			}
		}
	}
	effAtk := pAtk
	if maxSupp >= 0.60 {
		effAtk = pAtk * (1.0 - 0.72*maxSupp)
	}
	if effAtk > p.maxAttack {
		p.maxAttack = effAtk
	}
	clean := pv[DimNumericPurity] > 0.8 || pv[DimAlphaIdentPurity] > 0.8 || pv[DimHashLike] > 0.85 || maxSupp >= 0.65
	if !clean && (effAtk > 0.25 || pv[DimQuoteImbalance] > 0.4 || pv[DimSymbolRichness] > 0.25) {
		p.anomalous++
	}
	// Discount prose/minified-JS/source-code/article/clean-struct suppressed fields when picking highest-risk parameter
	supp := maxSupp * 0.75
	risk := effAtk*2.0 + pv[DimQuoteImbalance]*0.5 + pv[DimBracketNesting]*0.4 + pv[DimSymbolRichness]*0.4 - supp

	if p.count == 0 || risk > p.margin {
		p.margin = risk
		copy(p.chosen[:], src[:88])
	}
	p.count++
	// Suppression used to select a representative above is computed
	// after bounding. Component eligibility uses the original prefix.
	if src[DimPrimPromptInj] < .45 && src[Dim2xSubURLAuthorityRisk] < .75 && src[Dim2xSubOpenRedirect] < .75 {
		for d := Dim2xSuppressProse; d <= Dim2xSuppressCleanStruct; d++ {
			if src[d] >= .65 {
				return
			}
		}
	}
	if !p.eligible {
		copy(p.primitive[:], src[16:40])
		copy(p.subtype[:], src[64:76])
		copy(p.confirmation[:], src[Dim2xMultiPrimConfirm:Dim2xSubURLAuthorityRisk+1])
		p.eligible = true
		return
	}
	peakInto(p.primitive[:], src[16:40])
	peakInto(p.subtype[:], src[64:76])
	peakInto(p.confirmation[:], src[Dim2xMultiPrimConfirm:Dim2xSubURLAuthorityRisk+1])
}

// Strict comparisons preserve the sign of zero and ties in the original
// chosen prefix just like the ordered visitor.
func peakInto(dst, src []float32) {
	for j, v := range src {
		if v > dst[j] {
			dst[j] = v
		}
	}
}
func (p *httpFlowMoments) project(hb *[40]float32, dst *[88]float32) {
	*dst = p.chosen
	if p.count == 0 {
		return
	}
	hb[Dim2xHTTPMaxParamAtk-88] = p.maxAttack
	hb[Dim2xHTTPAnomParamRat-88] = clamp01(float64(p.anomalous) / float64(p.count))
	if !p.eligible {
		return
	}
	peakInto(dst[16:40], p.primitive[:])
	peakInto(dst[64:76], p.subtype[:])
	peakInto(dst[Dim2xMultiPrimConfirm:Dim2xSubURLAuthorityRisk+1], p.confirmation[:])
}
