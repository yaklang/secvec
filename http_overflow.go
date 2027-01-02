package secvec

type overflowBudget struct {
	fields, bytes int
	partial       bool
}

type overflowField struct {
	loc         ParamLocation
	name, value string
	raw         []byte
	meta        httpFieldMeta
	hints       httpKeySignals
}

func locationIndex(loc ParamLocation) int {
	switch loc {
	case LocPath:
		return 0
	case LocQuery:
		return 1
	case LocBody:
		return 2
	case LocHeader:
		return 3
	case LocCookie:
		return 4
	}
	panic("secvec: unknown HTTP parameter location")
}

// Select by independent evidence. Break ties in wire order and never
// transfer evidence from a discarded field to a retained one.
func httpRegionScore(v *PVec2x, risk float32) float32 {
	score := max(risk, v[Dim2xShortProbeRisk], v[Dim2xMultiPrimConfirm], v[DimEvasionUnicodeSplit], v[DimReconScannerSignal])
	return score + 0.1*max(v[DimQuoteImbalance], v[DimWeirdWhitespace], v[DimNestedEncodeDepth])
}
