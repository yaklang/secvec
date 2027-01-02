package secvec_tests

import (
	"testing"

	"github.com/yaklang/minirehs/morpheme"
	"github.com/yaklang/secvec"
)

func TestIslandReadoutAvailability(t *testing.T) {
	w := morpheme.NewWorkspace()
	raw := []byte("price(sum(item))")
	w.Reset(morpheme.DefaultConfig())
	w.FeedChunk(raw[:3])
	if d := secvec.AssessIslands(w); d.Available || d.Recovered {
		t.Fatal("unfinished input produced a result")
	}
	w.ReduceField(raw, morpheme.ModePayload, morpheme.FieldRequest{})
	clear(raw)
	first := secvec.AssessIslands(w)
	if !first.Available || first.Recovered || first.Family != "" {
		t.Fatalf("ordinary input %+v", first)
	}
	if d := secvec.IslandHead(255).Assess(w); d.Available || d.Recovered {
		t.Fatal("unknown contributor produced evidence")
	}
	for _, h := range []secvec.IslandHead{secvec.IslandCombined, secvec.IslandDispatch, secvec.IslandScalar, secvec.IslandInterpolation,
		secvec.IslandRecordConflict,
		secvec.IslandMessageConflict,
		secvec.IslandApplication,
		secvec.IslandLinePair,
		secvec.IslandMapping,
		secvec.IslandMemberWrite,
		secvec.IslandRequest,
		secvec.IslandRelativePath,
		secvec.IslandRelay,
		secvec.IslandStylesheet,
		secvec.IslandTaggedCall,
		secvec.IslandCounted,
		secvec.IslandTransfer,
	} {
		if d := h.Assess(nil); d.Available || d.Recovered {
			t.Fatal("missing field acquired evidence")
		}
		if d := h.Assess(w); !d.Available || d.Recovered || d.Family != "" {
			t.Errorf("head %v fabricated evidence %+v", h, d)
		}
		status := w.Status
		for _, flag := range []morpheme.AnalysisStatus{morpheme.StatusOverflowDepth, morpheme.StatusInvalidEncoding} {
			w.Status = status | flag
			d := h.Assess(w)
			if d.Available || d.Recovered || d.Status != w.Status || d.Score != 0 {
				t.Errorf("head %v accepted incomplete input %+v", h, d)
			}
		}
		w.Status = status
	}
	if d := secvec.AssessIslands(w); d != first {
		t.Fatal("readout changed the selected evidence")
	}
}

func reduceEvidenceField(w *morpheme.Workspace, b []byte, m morpheme.InputMode, request morpheme.FieldRequest) *morpheme.Workspace {
	w.ReduceField(b, m, request)
	return w
}

func assessEvidence(t *testing.T, head secvec.IslandHead, w *morpheme.Workspace) secvec.IslandAssessment {
	t.Helper()
	d := head.Assess(w)
	if !d.Available {
		t.Fatalf("missing island evaluation: %d status=%v", head, d.Status)
	}
	return d
}

func TestIslandResultBoundaries(t *testing.T) {
	var no *morpheme.Workspace
	var noVector *secvec.PVec2x
	if secvec.ProjectIslandRoles(no).Available || secvec.ProjectRecord(no).Available || noVector.IsolatedRecordSignal(0) {
		t.Fatal("nil evidence")
	}
	var v secvec.PVec2x
	if v.IsolatedRecordSignal(-1) || v.IsolatedRecordSignal(len(v)) {
		t.Fatal("out-of-range signal")
	}
	w := morpheme.NewWorkspace()
	w.Reset(morpheme.DefaultConfig())
	w.FeedChunk([]byte("manual"))
	if secvec.ProjectIslandRoles(w).Available || secvec.ProjectRecord(w).Available {
		t.Fatal("premature evidence")
	}
	w.Finish()
	roles, rec := secvec.ProjectIslandRoles(w), secvec.ProjectRecord(w)
	if !roles.Available || !rec.Available || rec.Supports(-1) || rec.Supports(0) || rec.Supports(len(v)) {
		t.Fatal("wrong field coverage", rec, roles)
	}
	w.Status |= morpheme.StatusOverflowDepth
	if secvec.ProjectIslandRoles(w).Available || secvec.ProjectRecord(w).Available {
		t.Fatal("truncated evidence")
	}
	if !roles.Available || !rec.Available {
		t.Fatal("detached results changed")
	}
}
