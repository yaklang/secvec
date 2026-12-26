package morpheme_test

import (
	core "github.com/yaklang/minirehs/morpheme"
	legacy "github.com/yaklang/secvec/morpheme"
	"slices"
	"testing"
)

func TestKernelCompatibility(t *testing.T) {
	var w *core.Workspace = legacy.NewWorkspace()
	var same *legacy.Workspace = w
	if same != w || legacy.WorkspaceFixedBytes() != core.WorkspaceFixedBytes() || legacy.Version != "secvec.morpheme.v1" {
		t.Fatal("workspace or schema mismatch")
	}
	b := []byte("label(42, 'abc')")
	w.Reset(core.DefaultConfig())
	same.FeedChunk(b[:6])
	w.FeedChunk(b[6:])
	same.Finish()
	ref := core.NewWorkspace()
	ref.Scan(b, legacy.DefaultConfig())
	var v legacy.Semantic128 = same.ProjectVector()
	if w.Status != ref.Status || v != ref.ProjectVector() || !slices.Equal(w.PrimaryAtoms(), ref.PrimaryAtoms()) {
		t.Fatal("the two import paths did not share one stream")
	}
}
