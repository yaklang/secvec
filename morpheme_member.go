package secvec

import "github.com/yaklang/secvec/morpheme"

// A name has no authority by itself. The receiver and target must
// occur consecutively in one complete write. Keep exact case and
// require a further property past the shared object.
func sharedReceiver(path morpheme.MemberPath) bool {
	for i := 0; i+1 < path.Len(); i++ {
		if path.Is(i, "__proto__") {
			return true
		}
		if i+2 < path.Len() && (path.Is(i, "constructor") || i == 0 && path.Is(0, "Object")) && path.Is(i+1, "prototype") {
			return true
		}
	}
	return false
}

// A merge or a path-aware binder is a prerequisite for any effect.
// The observation never serves as an independent blocking signal.
func memberWriteDecision(w *morpheme.Workspace) islandDecision {
	hit, ok := w.MatchMemberWrite(sharedReceiver)
	if !ok {
		return islandDecision{}
	}
	return islandDecision{family: ClassProtoPollution, start: hit.RawStart, end: hit.RawEnd,
		decoded: hit.Transform != 0, structural: true, contextual: true, recover: true}
}
