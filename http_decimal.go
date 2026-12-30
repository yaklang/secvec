//go:build minirehs_regions

package secvec

// A clean unsigned integer has no syntax window, risk, or evidence.
// These are the only nonzero global inputs. Preserve the arrival order
// of the three running sums just as in HTTPGlobalVector.observe.
func (g *HTTPGlobalVector) observeDecimal(v *PVec2x) {
	(*httpShapeMoments)(g[:88]).decimal(v)
}

func (g *httpShapeMoments) decimal(v *PVec2x) {
	g[DimNumericPurity] = max(g[DimNumericPurity], v[DimNumericPurity])
	g[DimPayloadLenLog] = max(g[DimPayloadLenLog], v[DimPayloadLenLog])
	g[DimShannonEntropy] = max(g[DimShannonEntropy], v[DimShannonEntropy])
	g[DimRepeatRunRatio] = max(g[DimRepeatRunRatio], v[DimRepeatRunRatio])
	g[48] += v[DimNumericPurity]
	g[54] += v[DimPayloadLenLog]
	g[55] += v[DimShannonEntropy]
}
