package triage

import (
	"bytes"

	"strings"
	"testing"

	"github.com/yaklang/secvec"
	"github.com/yaklang/secvec/morpheme"
)

func TestAutoContrastiveRetrievalAndStrictTrainHoldoutIsolation(t *testing.T) {
	_, holdout := secvec.BuildAuthorizedMorphemeTrainingSamples()
	eng, err := DefaultEngine()
	if err != nil {
		t.Fatalf("DefaultEngine: %v", err)
	}

	// Verify strict zero GroupKey and zero byte-SHA256 leakage between ReferenceIndex and Holdout!
	gOver, bOver := eng.ReferenceIndex().VerifyDisjointFromHoldout(holdout)
	if gOver != 0 || bOver != 0 {
		t.Fatalf("train/holdout leakage detected: groupOverlaps=%d, byteOverlaps=%d", gOver, bOver)
	}

	// Verify automatic minimal-difference retrieval when Contrast is NOT manually passed
	rep := eng.Diagnose(CaseInput{
		Mode:     "payload",
		Expected: "benign",
		Input:    "1 + 1 = 2",
	})
	if rep.Contrast == nil || rep.Contrast.Source != "auto_authorized_corpus" || rep.Contrast.NearestOpposite == nil {
		t.Fatalf("expected auto_authorized_corpus contrast match, got %+v", rep.Contrast)
	}
	if !rep.Contrast.NearestOpposite.IsAttack {
		t.Fatalf("expected NearestOpposite for benign target to be an attack sample, got %+v", rep.Contrast.NearestOpposite)
	}

	// Verify manual contrast separability check (`1 + 1 = 2` vs `' OR 1 + 1 = 2--`)
	repManual := eng.Diagnose(CaseInput{
		Mode:     "payload",
		Expected: "benign",
		Input:    "1 + 1 = 2",
		Contrast: "' OR 1 + 1 = 2--",
	})
	if repManual.Contrast == nil || !repManual.Contrast.SeparableInSemantic128 {
		t.Fatalf("expected manual contrast to be separable in Semantic128, got %+v", repManual.Contrast)
	}
}

func TestCrossFamilyRootCauseClusteringAndMedoidSelection(t *testing.T) {
	eng, err := DefaultEngine()
	if err != nil {
		t.Fatalf("DefaultEngine: %v", err)
	}

	batch := []CaseInput{
		// Group A: Cross-family widechar compatibility evasions (SQLi, XSS, CMDi, SSTI)
		{ID: "wide-sqli-1", Mode: "payload", Expected: "attack", ExpectedFamily: "AtkSQLi", Input: "１＇ ＯＲ １＝１"},
		{ID: "wide-sqli-2", Mode: "payload", Expected: "attack", ExpectedFamily: "AtkSQLi", Input: "９９＇ ＯＲ ２＝２"},
		{ID: "wide-xss-1", Mode: "payload", Expected: "attack", ExpectedFamily: "AtkXSS", Input: "＜ｓｃｒｉｐｔ＞ａｌｅｒｔ（１）＜／ｓｃｒｉｐｔ＞"},
		{ID: "wide-cmdi-1", Mode: "payload", Expected: "attack", ExpectedFamily: "AtkCMDi", Input: "； ｃａｔ ／ｅｔｃ／ｐａｓｓｗｄ"},
		{ID: "wide-ssti-1", Mode: "payload", Expected: "attack", ExpectedFamily: "AtkSSTI", Input: "｛｛ ７＊７ ｝｝"},
		// Group B: Cross-family bare context-dependent tokens (CMDi, SQLi, Deser)
		{ID: "ctx-cmdi-1", Mode: "payload", Expected: "attack", ExpectedFamily: "AtkCMDi", Input: "whoami"},
		{ID: "ctx-cmdi-2", Mode: "payload", Expected: "attack", ExpectedFamily: "AtkCMDi", Input: "uname"},
		{ID: "ctx-sqli-1", Mode: "payload", Expected: "attack", ExpectedFamily: "AtkSQLi", Input: "select"},
		{ID: "ctx-deser-1", Mode: "payload", Expected: "attack", ExpectedFamily: "AtkDeserialization", Input: "java.lang.Object"},
		// Context-only labels exercise clustering even after wide-character fixes.
		{ID: "ctx-member-1", Mode: "payload", Expected: "attack", ExpectedFamily: "AtkDeserialization", Input: "java.lang.String"},
		{ID: "ctx-name-1", Mode: "payload", Expected: "attack", ExpectedFamily: "AtkCMDi", Input: "hostname"},
		{ID: "ctx-name-2", Mode: "payload", Expected: "attack", ExpectedFamily: "AtkSQLi", Input: "limit"},
		// Passing baseline sanity item
		{ID: "pass-benign-1", Mode: "payload", Expected: "benign", Input: "hello world"},
	}

	rep := eng.DiagnoseBatch(batch, DefaultBatchOptions())
	if rep.PassCount < 1 {
		t.Fatalf("expected >= 1 pass case, got %d", rep.PassCount)
	}
	if rep.TotalErrors < 6 || rep.ClusterCount == 0 || rep.ClusterCount >= rep.TotalErrors {
		t.Fatalf("expected compact clustering over errors: errors=%d clusters=%d", rep.TotalErrors, rep.ClusterCount)
	}
	if rep.CrossFamilyClusters < 1 {
		t.Fatalf("expected >= 1 cross-family cluster unifying SQLi/XSS/CMDi, got %d", rep.CrossFamilyClusters)
	}
	for i, cl := range rep.PrioritizedClusters {
		if cl.MedoidID == "" || cl.ShortestWitnessID == "" {
			t.Fatalf("cluster %s missing medoid or shortest witness: %+v", cl.ClusterID, cl)
		}
		if i > 0 && rep.PrioritizedClusters[i-1].PriorityScore < cl.PriorityScore {
			t.Fatalf("clusters not sorted by PriorityScore DESC: %.3f < %.3f",
				rep.PrioritizedClusters[i-1].PriorityScore, cl.PriorityScore)
		}
	}
}

func TestCompletenessProfileOverflowTruncationAndHTTPIsolation(t *testing.T) {
	// 1. Tight budget overflow MUST degrade AnalysisCompleteness AND cap DecisionConfidence (never high-confidence safe!)
	smallBudget := morpheme.DefaultBudget()
	smallBudget.MaxInputBytes = 24
	engOverflow, err := NewEngine(EngineOptions{
		EnableAutoContrast: false,
		EnableSidecarModel: false,
		EnableTierLadder:   false,
		CustomBudget:       &smallBudget,
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	repOver := engOverflow.Diagnose(CaseInput{
		Mode:     "payload",
		Expected: "attack",
		Input:    strings.Repeat("A", 64) + "' OR 1=1--",
	})
	if !repOver.Completeness.HasResourceOverflow || repOver.Completeness.AnalysisCompleteness > 0.50 {
		t.Fatalf("expected overflowed AnalysisCompleteness <= 0.50, got %+v", repOver.Completeness)
	}
	if repOver.Completeness.DecisionConfidence > 0.50 {
		t.Fatalf("expected overflowed DecisionConfidence bounded <= 0.50, got %.3f", repOver.Completeness.DecisionConfidence)
	}

	// 2. HTTP multi-field TransportBoundary isolation: `a="1 +"` and `b="2 = 3"` MUST NOT leak across fields!
	eng, err := DefaultEngine()
	if err != nil {
		t.Fatalf("DefaultEngine: %v", err)
	}
	rawHTTP := "GET /api/calc?a=1%20%2B&b=2%20%3D%203 HTTP/1.1\r\nHost: example.com\r\n\r\n"
	repHTTP := eng.Diagnose(CaseInput{
		Mode:     "http",
		Expected: "benign",
		Input:    rawHTTP,
	})
	if repHTTP.Completeness.HTTPFieldsIsolated < 2 || repHTTP.Completeness.CrossFieldLeakage {
		t.Fatalf("expected >=2 isolated HTTP fields and CrossFieldLeakage=false, got %+v", repHTTP.Completeness)
	}
	for _, c := range repHTTP.Morpheme.Composites {
		if c.Kind == "NumericComparison" && c.Truth == "ConstantTrue" {
			t.Fatalf("false cross-HTTP-field NumericComparison(ConstantTrue) leaked: %+v", c)
		}
	}

	var buf bytes.Buffer
	RenderSingleReport(&buf, repHTTP)
	if !strings.Contains(buf.String(), "TransportBoundary isolation") {
		t.Fatalf("missing TransportBoundary note in rendered report:\n%s", buf.String())
	}
}

func TestReplayRejectsPartialOrChangedInputs(t *testing.T) {
	a := SnapshotRecord{ID: "a", InputDigest: "1"}
	b := SnapshotRecord{ID: "b", InputDigest: "2"}
	base := SnapshotFile{Records: []SnapshotRecord{a, b}}
	for _, records := range [][]SnapshotRecord{{a}, {a, a}, {a, {ID: "b", InputDigest: "3"}}, {a, {ID: "b", InputDigest: "2", EvaluationError: "failed"}}} {
		if d := DiffSnapshots(base, SnapshotFile{Records: records}); !d.HasBlockingRegression || d.InvalidComparison == "" {
			t.Fatal(d)
		}
	}
	if d := DiffSnapshots(base, SnapshotFile{Records: []SnapshotRecord{b, a}}); d.HasBlockingRegression || d.ComparedCases != 2 {
		t.Fatal(d)
	}
}
