package triage

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"

	"github.com/yaklang/secvec"
	"github.com/yaklang/secvec/morpheme"
)

func TestFullChainObservabilityAndFiveWayRootCause(t *testing.T) {
	eng, err := DefaultEngine()
	if err != nil {
		t.Fatalf("DefaultEngine: %v", err)
	}

	// 1. Bucket 5 (RC_MISSING_BUSINESS_CONTEXT @ S0_InputFramingContext -> STEP_4)
	for _, sample := range []struct {
		inp string
		exp string
	}{
		{"whoami", "attack"},
		{"id", "attack"},
		{"/var/log/nginx/access.log", "attack"},
		{"127.0.0.1:8080", "attack"},
	} {
		rep := eng.Diagnose(CaseInput{Mode: "payload", Expected: sample.exp, Input: sample.inp})
		if len(rep.StageTraces) != 8 {
			t.Fatalf("expected 8 stage traces, got %d", len(rep.StageTraces))
		}
		if rep.Recommendation.Category != RCMissingBusinessContext || rep.Recommendation.Step != Step4RequireURLHTTPContextAbstain {
			t.Fatalf("input %q: got cat=%s step=%s, want %s / %s",
				sample.inp, rep.Recommendation.Category, rep.Recommendation.Step, RCMissingBusinessContext, Step4RequireURLHTTPContextAbstain)
		}
		if rep.Recommendation.EarliestDivergence.Stage != StageS0FramingContext {
			t.Fatalf("input %q: expected divergence at S0, got %s", sample.inp, rep.Recommendation.EarliestDivergence.Stage)
		}
	}

	// 2. Bucket 1 (RC_LEXICAL_ATOM_GAP @ S1/S2 -> STEP_2): Fullwidth & C1 NEL / 1e0UNION
	repWide := eng.Diagnose(CaseInput{Mode: "payload", Expected: "attack", Input: "１＇ ＯＲ １＝１"})
	if repWide.Recommendation.OutcomeType == "FN" {
		if repWide.Recommendation.Category != RCLexicalAtomGap || repWide.Recommendation.Step != Step2ExtendMorphemeReduction {
			t.Fatalf("widechar SQLi: got cat=%s step=%s, want RCLexicalAtomGap / Step2",
				repWide.Recommendation.Category, repWide.Recommendation.Step)
		}
	}
	repNEL := eng.Diagnose(CaseInput{Mode: "query", Expected: "attack", Input: "1%c2%85OR%c2%851=1"})
	if repNEL.Recommendation.OutcomeType == "FN" {
		if repNEL.Recommendation.Category != RCLexicalAtomGap {
			t.Fatalf("C1 NEL query SQLi: got cat=%s, want RCLexicalAtomGap", repNEL.Recommendation.Category)
		}
		if repNEL.Recommendation.EarliestDivergence.Stage != StageS2BoundaryEvidence {
			t.Fatalf("C1 NEL query SQLi: expected divergence at S2_BoundaryEvidence, got %s",
				repNEL.Recommendation.EarliestDivergence.Stage)
		}
	}

	// 3. Bucket 2 (RC_STRUCTURAL_REDUCTION_ERROR @ S3/S4 -> STEP_2): Partial-AST arithmetic tautology / novel wrapper
	repStruct := eng.Diagnose(CaseInput{Mode: "payload", Expected: "attack", Input: "9412' || 13 + 29 = 42"})
	if repStruct.Recommendation.OutcomeType == "FN" && repStruct.Recommendation.Category != RCStructuralReductionError {
		t.Fatalf("partial-AST arithmetic tautology: got cat=%s, want RCStructuralReductionError (div=%+v)",
			repStruct.Recommendation.Category, repStruct.Recommendation.EarliestDivergence)
	}

	// 4. Bucket 3 (RC_FEATURE_PROJECTION_LOSS @ S5 -> STEP_2): Long benign prose diluting localized breakout island
	longProse := strings.Repeat("Normal quarterly retail inventory audit report indicates stable regional logistics throughput across warehouses. ", 8)
	diluted := longProse + " 91' || 15 + 27 = 42 " + longProse
	repDiluted := eng.Diagnose(CaseInput{Mode: "payload", Expected: "attack", Input: diluted})
	if repDiluted.Recommendation.OutcomeType == "FN" {
		if repDiluted.Recommendation.Category != RCFeatureProjectionLoss ||
			repDiluted.Recommendation.EarliestDivergence.Stage != StageS5FeatureProjection {
			t.Fatalf("diluted island: got cat=%s stage=%s, want RCFeatureProjectionLoss @ S5",
				repDiluted.Recommendation.Category, repDiluted.Recommendation.EarliestDivergence.Stage)
		}
	}

	// 5. Bucket 4 (RC_MODEL_CLASSIFICATION_BIAS @ S6/S7 -> STEP_3): Markdown-fenced exploit routed to non-alert
	fenced := "```sql\nSELECT * FROM users WHERE id = '1' OR 1=1--\n```"
	repFenced := eng.Diagnose(CaseInput{Mode: "payload", Expected: "attack", Input: fenced})
	if repFenced.Recommendation.OutcomeType == "FN" {
		if repFenced.Recommendation.Category != RCModelClassificationBias || repFenced.Recommendation.Step != Step3CalibrateOrTrainModel {
			t.Fatalf("fenced SQLi: got cat=%s step=%s, want RCModelClassificationBias / Step3",
				repFenced.Recommendation.Category, repFenced.Recommendation.Step)
		}
	}
}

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

func TestIncrementalReplaySnapshotAndRegressionGate(t *testing.T) {
	eng, err := DefaultEngine()
	if err != nil {
		t.Fatalf("DefaultEngine: %v", err)
	}
	cases := []CaseInput{
		{ID: "c1", Mode: "payload", Expected: "attack", Input: "１＇ ＯＲ １＝１"},
		{ID: "c2", Mode: "payload", Expected: "attack", Input: "1' UNION SELECT username, password FROM users--"},
		{ID: "c3", Mode: "payload", Expected: "benign", Input: "order_id=99182"},
	}

	snapPath := filepath.Join(t.TempDir(), "base_b0.json")
	baseSnap := eng.CaptureSnapshot(cases, secvec.AblationB0Baseline, "B0")
	if err := SaveSnapshotFile(snapPath, baseSnap); err != nil {
		t.Fatalf("SaveSnapshotFile: %v", err)
	}
	loaded, err := LoadSnapshotFile(snapPath)
	if err != nil || len(loaded.Records) != len(cases) {
		t.Fatalf("LoadSnapshotFile: err=%v len=%d", err, len(loaded.Records))
	}

	// Native alerts already include the wide-character fix. Ablation must not invent gains.
	diffB6 := eng.CompareTiers(cases, secvec.AblationB0Baseline, secvec.AblationB6LearnedModel)
	if diffB6.FixedFN != 0 || diffB6.HasBlockingRegression || diffB6.ComparedCases != len(cases) {
		t.Fatalf("expected FixedFN=0 and HasBlockingRegression=false, got %+v", diffB6)
	}

	// Model a historical missed alert to test recovery independently of current detector quality.
	historical := loaded
	historical.Records = append([]SnapshotRecord(nil), loaded.Records...)
	historical.Records[0].Alert = false
	if d := DiffSnapshots(historical, baseSnap); d.FixedFN != 1 || d.HasBlockingRegression {
		t.Fatalf("recovery: %+v", d)
	}
	// Inject synthetic lost hit & new FP -> gate MUST trigger HasBlockingRegression
	regCand := eng.CaptureSnapshot(cases, secvec.AblationB0Baseline, "BrokenCandidate")
	regCand.Records[1].Alert = false // lost SQLi hit
	regCand.Records[2].Alert = true  // new benign FP
	regDiff := DiffSnapshots(loaded, regCand)
	if !regDiff.HasBlockingRegression || regDiff.RegressedLostHits != 1 || regDiff.RegressedNewFP != 1 {
		t.Fatalf("expected blocking regression (LostHits=1, NewFP=1), got %+v", regDiff)
	}
}

func TestQuantitativeToolValidationBenchmark(t *testing.T) {
	rep, err := RunToolValidationBenchmark("")
	if err != nil {
		t.Fatalf("RunToolValidationBenchmark: %v", err)
	}
	if !rep.ZeroTrainEvalLeakage {
		t.Fatalf("expected ZeroTrainEvalLeakage=true, got %+v", rep)
	}
	if rep.RootCauseAccuracyPct < 85.0 {
		t.Fatalf("expected RootCauseAccuracyPct >= 85%%, got %.2f%% (per-cat=%+v)",
			rep.RootCauseAccuracyPct, rep.PerCategoryLocalization)
	}
	if rep.SOPStepAccuracyPct < 90.0 {
		t.Fatalf("expected SOPStepAccuracyPct >= 90%%, got %.2f%%", rep.SOPStepAccuracyPct)
	}
	if rep.BenchmarkCompressionRatio < 3.0 {
		t.Fatalf("expected BenchmarkCompressionRatio >= 3.0x, got %.2fx", rep.BenchmarkCompressionRatio)
	}
	if rep.RegressionScenarioRecallPct != 100.0 || rep.FaultLevelDetectionPct != 100.0 {
		t.Fatalf("expected 100%% regression discovery recall, got scenarios=%.2f%% faults=%.2f%%",
			rep.RegressionScenarioRecallPct, rep.FaultLevelDetectionPct)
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

func TestHTTPExplanationOnlyUsesSelectedParameter(t *testing.T) {
	eng, err := DefaultEngine()
	if err != nil {
		t.Fatal(err)
	}
	ws := morpheme.NewWorkspace()
	deep := strings.Repeat("(", 34) + "3+7"
	req := func(query string) CaseInput {
		return CaseInput{Mode: "http", Expected: "benign", Input: "GET /" + query + " HTTP/1.1\r\nHost: example.test\r\nUser-Agent: " + deep + "\r\n\r\n"}
	}
	// A real field and a second neutral parameter. The manual contrast
	// must be embedded as the same single value with the same codec.
	c := req("?name=annual-report&tag=book")
	c.Contrast = "annual-report"
	r := eng.DiagnoseWithWorkspace(c, ws)
	m := r.Morpheme
	if r.Baseline.HTTPFields != 2 || m.Field == nil || m.Field.Location != "query" || m.OverflowFields != 0 ||
		r.InputExcerpt != c.Contrast || r.InputLength != len(c.Contrast) || r.Contrast == nil || r.Contrast.Semantic128CosineSim < 0.9999 || r.Contrast.LegacyPVec2xCosineSim < 0.9999 {
		t.Fatalf("selected %v excerpt %q, fields %d overflow %d contrast %v", m.Field, r.InputExcerpt, r.Baseline.HTTPFields, m.OverflowFields, r.Contrast)
	}
	if s := m.Field.WireSpan; s != nil && (s[0] < 0 || s[1] > len(c.Input) || s[1] <= s[0] || c.Input[s[0]:s[1]] != c.Contrast) {
		t.Fatalf("invalid wire span %v", s)
	}
	for _, atom := range m.Atoms {
		if atom.RawSpan[0] < 0 || atom.RawSpan[1] > r.InputLength {
			t.Fatalf("unexpected local span %v", atom.RawSpan)
		}
	}
	// Reuse must not fall back to the request line, headers or a stale field.
	r = eng.DiagnoseWithWorkspace(req(""), ws)
	if r.Morpheme.Field != nil || r.Morpheme.AtomsEmitted != 0 || r.Completeness.HasResourceOverflow || r.InputLength != 0 ||
		r.Contrast != nil || r.ModelContributions.SidecarTopClass != "" || r.Recommendation.Step != Step4RequireURLHTTPContextAbstain {
		t.Fatalf("unexpected header projection, atoms=%d step=%v", r.Morpheme.AtomsEmitted, r.Recommendation.Step)
	}
	// The second field cannot supply extra operands to the first one. It
	// still must trigger review even if the selected field was complete.
	r = eng.DiagnoseWithWorkspace(req("?tag=calm&n="+deep), ws)
	if r.InputExcerpt != "calm" || r.Morpheme.HasOverflow || r.Morpheme.OverflowFields != 1 ||
		!r.Completeness.HasResourceOverflow || r.Recommendation.OutcomeType != "REVIEW" || r.Contrast != nil {
		t.Fatalf("lost overflow from other field %q count=%d outcome=%s", r.InputExcerpt, r.Morpheme.OverflowFields, r.Recommendation.OutcomeType)
	}
	c.Contrast = deep
	if cmp := eng.DiagnoseWithWorkspace(c, ws).Contrast; cmp != nil {
		t.Fatal("incomplete comparison input participated in separability")
	}
}
