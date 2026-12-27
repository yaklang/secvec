package secvec

func embedFastCleanNumeric(raw []byte) (v PVec2x) {
	projectScalar(raw, cleanNumber, &v)
	return
}

func embedFastCleanAlphaIdent(raw []byte) (v PVec2x) {
	projectScalar(raw, cleanIdent, &v)
	return
}

func embedFastCleanUUIDOrHex(raw []byte) (v PVec2x) {
	projectScalar(raw, cleanHex, &v)
	return
}
