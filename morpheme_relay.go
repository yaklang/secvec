package secvec

import "github.com/yaklang/minirehs/morpheme"

// A channel name alone describes neither the caller's authority nor
// a forwarded argument. Require a complete invocation under the native
// receiver. Rebinding or validation inside the callback is not transparent.
func commandChannel(x morpheme.Expression) bool {
	return x.LiteralIs("exec") || x.LiteralIs("execute") || x.LiteralIs("run") ||
		x.LiteralIs("spawn") || x.LiteralIs("shell") || x.LiteralIs("command")
}

func channelDispatch(x morpheme.Expression) bool {
	return x.Count() == 2 && (x.Calls("ipcRenderer", "send") || x.Calls("ipcRenderer", "invoke") ||
		x.Calls("ipcRenderer", "sendSync")) && commandChannel(x.Child(0))
}

// This is a client-side script surface. It provides no proof that
// the receiver runs a command. Never issue a second server-side verdict,
// infer a probability or enable blocking based on this observation.
func scriptRelay(w *morpheme.Workspace) islandDecision {
	r := w.CompleteLayout()
	tree := r.CompleteInvocation()
	call := tree.Root()
	if call.Count() != 2 {
		return islandDecision{}
	}
	fields := call.Child(1)
	if !fields.IsRecord() || fields.Count() != 1 {
		return islandDecision{}
	}
	op := fields.Child(0)
	switch {
	case channelDispatch(call):
		if !(op.FieldIs("command") || op.FieldIs("cmd") || op.FieldIs("script")) || !op.CompoundLiteral() {
			return islandDecision{}
		}
	case call.Calls("contextBridge", "exposeInMainWorld"):
		if !call.Child(0).NamedLiteral() || !op.IsLambda() || !op.ForwardsParameter(1) || !channelDispatch(op.Child(0)) ||
			!(op.FieldIs("exec") || op.FieldIs("execute") || op.FieldIs("run") || op.FieldIs("spawn") || op.FieldIs("shell")) {
			return islandDecision{}
		}
	default:
		return islandDecision{}
	}
	lo, hi, view := call.Span()
	return islandDecision{start: lo, end: hi, decoded: view != morpheme.ViewRaw, family: ClassXSS, recover: true, contextual: true, structural: true}
}
