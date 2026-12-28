package secvec

func componentHTML(b []byte) bool {
	return secVecMarkupRegionPlan.EvalComponentBytes(b)
}
