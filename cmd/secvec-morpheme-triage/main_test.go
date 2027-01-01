package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/yaklang/secvec/morpheme"
)

func TestFourStepTriageBranches(t *testing.T) {
	// 1. Bare command word ("whoami") or clean log path ("/var/log/nginx/access.log") without HTTP context
	//    -> MUST prescribe STEP_4_REQUIRE_URL_HTTP_CONTEXT_OR_ABSTAIN!
	for _, sample := range []struct {
		input    string
		expected string
	}{
		{"whoami", "attack"},
		{"id", "attack"},
		{"/var/log/nginx/access.log", "benign"},
		{`C:\Windows\Temp\a.log`, "benign"},
		{"image_001.png", "benign"},
	} {
		rep := RunTriage(CaseInput{
			Mode:     "payload",
			Expected: sample.expected,
			Input:    sample.input,
		})
		if rep.Recommendation.Step != Step4RequireURLHTTPContextAbstain {
			t.Fatalf("input %q (expected=%s): got step %s, want %s (summary=%s)",
				sample.input, sample.expected, rep.Recommendation.Step, Step4RequireURLHTTPContextAbstain, rep.Recommendation.Summary)
		}
	}

	// 2. Contrastive separability check:
	//    Clean mathematical equality "1 + 1 = 2" vs breakout SQL tautology "' OR 1 + 1 = 2--"
	//    Semantic128 MUST cleanly separate them (SeparableInSemantic128 == true).
	repMath := RunTriage(CaseInput{
		Mode:     "payload",
		Expected: "benign",
		Input:    "1 + 1 = 2",
		Contrast: "' OR 1 + 1 = 2--",
	})
	if repMath.Contrast == nil || !repMath.Contrast.SeparableInSemantic128 {
		t.Fatalf("expected '1 + 1 = 2' vs \"' OR 1 + 1 = 2--\" to be separable in Semantic128, got %+v", repMath.Contrast)
	}

	// 3. Representation-overlap guard (Step 2):
	//    When two nearly isomorphic strings ("user_a = 100" vs "user_b = 200") are passed as opposite classes,
	//    Semantic128 cosine similarity is > 0.95 -> if forced as a bad case, Step 2 blocks blind retraining!
	ws := morpheme.NewWorkspace()
	ws.Scan([]byte("123 = 123"), morpheme.DefaultConfig())
	repOverlap := classifyFourStepRecommendation(
		CaseInput{Mode: "payload", Expected: "attack", Input: "order_count = 10", Contrast: "item_count = 20"},
		BaselineVerdict{Alert: false, PredictedClass: "BenignStructured"},
		ws,
		ws.ProjectVector(),
		MorphemeSummary{Mode: "payload", BytesScanned: 16},
		&ContrastDiagnosis{
			ContrastExcerpt:        "item_count = 20",
			Semantic128CosineSim:   0.985,
			SeparableInSemantic128: false,
		},
	)
	if repOverlap.Step != Step2ExtendMorphemeReduction {
		t.Fatalf("expected representation overlap to trigger %s, got %s", Step2ExtendMorphemeReduction, repOverlap.Step)
	}

	// 4. Morpheme-separable FN (Step 3):
	//    C1 NEL / fullwidth / scientific boundary SQL predicate has clear morpheme evidence;
	//    if baseline B0 missed it, prescription MUST be Step 3 (Model Learning/Calibration, zero new hardcoded rules)!
	wsFN := morpheme.NewWorkspace()
	cfgQ := morpheme.DefaultConfig()
	cfgQ.Mode = morpheme.ModeQuery
	wsFN.Scan([]byte("1%c2%85OR%c2%851=1"), cfgQ)
	vecFN := wsFN.ProjectVector()
	msumFN := buildMorphemeSummary(wsFN, vecFN, []byte("1%c2%85OR%c2%851=1"), "query")
	recFN := classifyFourStepRecommendation(
		CaseInput{Mode: "query", Expected: "attack", Input: "1%c2%85OR%c2%851=1"},
		BaselineVerdict{Alert: false, PredictedClass: "BenignNaturalText"},
		wsFN,
		vecFN,
		msumFN,
		nil,
	)
	if recFN.Step != Step3CalibrateOrTrainModel {
		t.Fatalf("expected morpheme-separable C1 NEL FN to prescribe %s, got %s (%s)",
			Step3CalibrateOrTrainModel, recFN.Step, recFN.Summary)
	}
}

func TestHTTPMultiFieldTransportIsolationInTriage(t *testing.T) {
	// Field a="1 +" and Field b="2 = 3" across HTTP query parameters MUST be separated by TransportBoundary
	// and MUST NOT form a false cross-field `1 + 2 = 3` NumericComparison!
	rawHTTP := "GET /api/calc?a=1%20%2B&b=2%20%3D%203 HTTP/1.1\r\nHost: example.com\r\n\r\n"
	rep := RunTriage(CaseInput{
		Mode:     "http",
		Expected: "benign",
		Input:    rawHTTP,
	})
	if rep.Baseline.HTTPFields < 2 {
		t.Fatalf("expected >= 2 dissected HTTP fields, got %d", rep.Baseline.HTTPFields)
	}
	for _, c := range rep.Morpheme.Composites {
		if c.Kind == "NumericComparison" && c.Truth == "ConstantTrue" {
			t.Fatalf("false cross-HTTP-field NumericComparison(ConstantTrue) leaked across TransportBoundary: %+v", c)
		}
	}

	var buf bytes.Buffer
	printHumanReport(&buf, rep)
	out := buf.String()
	if !strings.Contains(out, "TransportBoundary isolation") || !strings.Contains(out, string(rep.Recommendation.Step)) {
		t.Fatalf("unexpected human report output:\n%s", out)
	}
}

func TestIncompleteContrastDoesNotRecommendTraining(t *testing.T) {
	rep := RunTriage(CaseInput{Mode: "payload", Expected: "attack", Input: "total + amount = 10",
		Contrast: strings.Repeat("(", 40) + "1" + strings.Repeat(")", 40)})
	if rep.Contrast == nil || !rep.Contrast.Incomplete || rep.Contrast.SeparableInSemantic128 ||
		rep.Recommendation.Step != Step2ExtendMorphemeReduction {
		t.Fatalf("invalid comparison %+v, recommendation %+v", rep.Contrast, rep.Recommendation)
	}
}
