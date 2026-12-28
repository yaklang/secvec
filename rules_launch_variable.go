package secvec

func nativeBinding(b []byte) bool {
	return secVecTokenAssemblyPlan.EvalBindingBytes(b)
}
