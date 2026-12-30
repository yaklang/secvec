package secvec

import "github.com/yaklang/minirehs/morpheme"

// Standalone reference only for detached receipt differential tests.
func (o *islandObserver) read(raw []byte, mode morpheme.InputMode) *morpheme.Workspace {
	return o.readView(raw, mode, morpheme.FieldRequest{})
}

func (o *islandObserver) readView(raw []byte, mode morpheme.InputMode, view morpheme.FieldRequest) *morpheme.Workspace {
	if o.ws == nil {
		o.ws = morpheme.NewWorkspace()
	}
	o.ws.ReduceField(raw, mode, view)
	return o.ws
}
