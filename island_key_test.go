package secvec

// Standalone tests supply a single independent value.
func checkJSONDuplicateKeysL2(view []byte) bool {
	ok, _ := checkJSONDuplicateKeysAndDepthL2(islandJSONKeys.Project(view, false), true)
	return ok
}
