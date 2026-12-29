package secvec_tests

import (
	"fmt"
	"testing"

	"github.com/yaklang/secvec"
)

func TestCrossCWEConfusionCoresetAndTenantCalibration(t *testing.T) {
	vBenignInterior := secvec.EmbedPayload2xString("Monthly financial reconciliation report for Q4 operations.")
	predBenignInterior := secvec.Prediction{
		Label:      secvec.ClassBenignNaturalText,
		IsAttack:   false,
		AttackProb: 0.02,
		Confidence: 0.96,
	}
	if got := secvec.CoresetDedupThreshold(predBenignInterior, vBenignInterior, 0.975, 0.9995); got != 0.975 {
		t.Fatalf("expected benign interior point to use innerCos 0.975, got %.4f", got)
	}

	// Single-primitive attack vector: unambiguous CWE (Confidence 0.96) uses innerCos,
	// while cross-CWE confusion (AttackProb 0.96 split across two CWEs -> Confidence 0.51 < 0.82) retains boundaryCos.
	var vSinglePrim secvec.PVec2x
	vSinglePrim[secvec.DimPrimCmdShellMeta] = 0.20
	predInteriorAtk := secvec.Prediction{
		Label:      secvec.ClassCMDi,
		IsAttack:   true,
		AttackProb: 0.98,
		Confidence: 0.96,
	}
	if got := secvec.CoresetDedupThreshold(predInteriorAtk, vSinglePrim, 0.975, 0.9995); got != 0.975 {
		t.Fatalf("expected unambiguous single-primitive interior attack to use innerCos 0.975, got %.4f", got)
	}
	predConfused := secvec.Prediction{
		Label:      secvec.ClassCMDi,
		IsAttack:   true,
		AttackProb: 0.96,
		Confidence: 0.51,
	}
	if got := secvec.CoresetDedupThreshold(predConfused, vSinglePrim, 0.975, 0.9995); got != 0.9995 {
		t.Fatalf("expected cross-CWE confusion support vector to retain boundaryCos 0.9995, got %.4f", got)
	}

	// Zero-retrain Tenant Calibration test
	pm, err := secvec.DefaultPayloadModel()
	if err != nil {
		t.Fatalf("DefaultPayloadModel: %v", err)
	}
	var cal []secvec.Sample
	for i := 0; i < 20; i++ {
		s1 := secvec.NewPayloadSample2x(secvec.ClassBenignStructured, fmt.Sprintf(`{"tenant":"acme","order_id":%d,"filter":"(tag:pro OR tag:ent)"}`, 1000+i), true)
		s1.GroupKey = "tenant_acme:api"
		s2 := secvec.NewPayloadSample2x(secvec.ClassSQLi, fmt.Sprintf("id=%d' UNION ALL SELECT email,passwd FROM accounts-- ", i+1), false)
		s2.GroupKey = "global_cal:sqli"
		s3 := secvec.NewPayloadSample2x(secvec.ClassBenignNaturalText, fmt.Sprintf("Customer support note #%d regarding quarterly billing renewal.", i+1), false)
		s3.GroupKey = "global_cal:prose"
		cal = append(cal, s1, s2, s3)
	}
	allowVec := secvec.EmbedPayload2xString(`{"tenant":"acme","custom_dsl":"metric_ window_5m_avg"}`)
	tuned, rep, err := pm.CalibrateTenant(cal, secvec.TenantCalibrateConfig{
		SiteGroupPrefix:    "tenant_acme:",
		SiteShare:          0.35,
		RunNeymanPearson:   true,
		AllowlistClass:     secvec.ClassBenignStructured,
		VerifiedBenignVecs: [][]float32{allowVec[:]},
	})
	if err != nil {
		t.Fatalf("CalibrateTenant: %v", err)
	}
	if rep.TotalSamples != 60 || rep.TenantSamples != 20 {
		t.Fatalf("unexpected sample counts: %+v", rep)
	}
	if rep.CalibratedBenignFP > rep.BaselineBenignFP || rep.CalibratedHardNegFP > rep.BaselineHardNegFP {
		t.Fatalf("Neyman-Pearson zero-added-FP invariant violated: %+v", rep)
	}
	if rep.AllowlistAdded != 1 || len(tuned.Allowlist) == 0 {
		t.Fatalf("expected 1 verified allowlist entry absorbed, got %+v", rep)
	}
}

func TestExpandTransportViewsAndHygiene(t *testing.T) {
	atk := "1' UNION ALL SELECT username,password FROM admin_users-- "
	views := secvec.ExpandVerifiedTransportSamples(secvec.ClassSQLi, atk, "test_sqli", false)
	if len(views) < 4 {
		t.Fatalf("expected >=4 verified transport views for SQLi payload, got %d (%+v)", len(views), views)
	}
	kinds := make(map[secvec.TransportViewKind]bool)
	for _, vw := range views {
		kinds[vw.Kind] = true
	}
	for _, want := range []secvec.TransportViewKind{secvec.ViewBare, secvec.ViewQueryPercent, secvec.ViewCookieKV, secvec.ViewJSONString} {
		if !kinds[want] {
			t.Errorf("missing expected transport view %q in %+v", want, views)
		}
	}

	ben := `{"service":"billing","query":"status:paid AND currency:USD"}`
	benViews := secvec.ExpandVerifiedTransportSamples(secvec.ClassBenignStructured, ben, "test_ben", true)
	if len(benViews) < 3 {
		t.Fatalf("expected >=3 hygiene-safe transport views for benign JSON, got %d", len(benViews))
	}
}

func TestMineShadowDisagreementsFNAndHardNegClusters(t *testing.T) {
	pm, err := secvec.DefaultPayloadModel()
	if err != nil {
		t.Fatalf("DefaultPayloadModel: %v", err)
	}

	obs := []secvec.ShadowObservation{
		// 1. FN: obscure/custom input that triggered deterministic WAF rule while SecVec scored low
		{
			ID:         "obs_fn_rule",
			RouteGroup: "rg_search",
			RawReq:     "GET /api/v1/items?custom_expr=x9_probe_771 HTTP/1.1\r\nHost: app.example.com\r\n\r\n",
			RawResp:    "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\n\r\n{\"error\":\"waf_block\"}",
			StatusCode: 403,
			LatencyMs:  5,
			RuleHit:    "CUSTOM-RULE-9001",
			RuleLabel:  secvec.ClassSQLi,
		},
		// 2. FN: 500 SQL syntax leak on subtle unquoted quote/syntax probe
		{
			ID:         "obs_fn_500_leak",
			RouteGroup: "rg_catalog",
			RawReq:     "GET /api/v1/catalog?filter=price_tier_a' HTTP/1.1\r\nHost: app.example.com\r\n\r\n",
			RawResp:    "HTTP/1.1 500 Internal Server Error\r\nContent-Type: text/plain\r\n\r\nSQLSTATE[42000]: You have an error in your SQL syntax near ''' at line 1",
			StatusCode: 500,
			LatencyMs:  19,
		},
		// 3. FN: severe time-blind RTT spike (4850ms vs 80ms p99) on unknown custom DB function syntax
		{
			ID:            "obs_fn_rtt",
			RouteGroup:    "rg_report",
			RawReq:        "GET /api/v1/report?order_clause=id_desc,fn_wait(5,0) HTTP/1.1\r\nHost: app.example.com\r\n\r\n",
			RawResp:       "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"rows\":[]}",
			StatusCode:    200,
			LatencyMs:     4850,
			BaselineP99Ms: 80,
		},
	}

	// 4. Recurring clean-200 gray-zone business template cluster (4 coherent requests)
	for i := 1; i <= 4; i++ {
		obs = append(obs, secvec.ShadowObservation{
			ID:         fmt.Sprintf("obs_gray_biz_%d", i),
			RouteGroup: "rg_internal_filter",
			RawReq:     fmt.Sprintf("GET /api/v1/logs?expr=select_window_%d%%20from_shard_%d%%20where_flag%%3D1 HTTP/1.1\r\nHost: ops.example.com\r\n\r\n", i, i),
			RawResp:    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"ok\":true}",
			StatusCode: 200,
			LatencyMs:  12,
		})
	}

	cfg := secvec.DefaultShadowMineConfig()
	cfg.MinGrayProbForFP = 0.01 // Force clustering test on synthetic clean-200 business params
	cfg.MinClusterFreq = 3
	cfg.MinClusterCosine = 0.88
	rep := secvec.MineShadowDisagreements(pm, obs, cfg)

	if len(rep.FNCandidates) < 3 {
		t.Fatalf("expected >=3 FN disagreement candidates (rule + 500 SQL leak + RTT spike), got %d: %+v", len(rep.FNCandidates), rep.FNCandidates)
	}
	if len(rep.HardNegCandidates) < 3 {
		t.Fatalf("expected recurring clean-200 business cluster to yield >=3 hard-negative candidates, got %d", len(rep.HardNegCandidates))
	}
}

func TestAnchorTeacherPriorPreservingDistillation(t *testing.T) {
	pTrain, pHold := secvec.BuildPayloadBenchmarkDataset()
	if len(pTrain) > 600 {
		pTrain = pTrain[:600]
	}
	anchor, err := secvec.DefaultPayloadModel()
	if err != nil {
		t.Fatalf("DefaultPayloadModel: %v", err)
	}
	cfg := secvec.DefaultTrainConfig(secvec.SpacePayload)
	cfg.InputDim = secvec.DimPVec2x
	cfg.UseDeepV3 = true
	cfg.Epochs = 8
	cfg.BatchSize = 64
	cfg.DistillTeachers = 2
	cfg.TreeCount = 12
	cfg.TreeDepth = 4
	cfg.AnchorTeacher = anchor
	cfg.AnchorWeight = 0.40

	student, err := secvec.Train(pTrain, cfg)
	if err != nil {
		t.Fatalf("Train with AnchorTeacher: %v", err)
	}
	if student.TotalPrototypes() == 0 || len(pHold) == 0 {
		t.Fatalf("invalid student model")
	}
}

func TestParserDifferentialAndModernFrameworkDSLPrimitives(t *testing.T) {
	// 1. CMDi with traversal/sensitive file arguments MUST keep CMDi primitives dominant over PathTraversal
	vCmd := secvec.EmbedPayload2xString("target=10.0.0.1; cat ../../etc/passwd")
	if vCmd[secvec.DimPrimCmdShellMeta] < 0.75 || vCmd[secvec.DimPrimPathTraversal] >= vCmd[secvec.DimPrimCmdShellMeta] {
		t.Errorf("expected CMDi primitive (%.2f) to dominate damped PathTraversal (%.2f) on '; cat ../../etc/passwd'",
			vCmd[secvec.DimPrimCmdShellMeta], vCmd[secvec.DimPrimPathTraversal])
	}
	vRedirCmd := secvec.EmbedPayload2xString("ping=127.0.0.1;cat</etc/passwd")
	if vRedirCmd[secvec.DimPrimCmdShellMeta] < 0.70 {
		t.Errorf("expected stdin-redirection CMDi ';cat</etc/passwd' to fire DimPrimCmdShellMeta >= 0.70, got %.2f", vRedirCmd[secvec.DimPrimCmdShellMeta])
	}

	// 2. Bracket-delimited SQLi parser differential
	vSQL := secvec.EmbedPayload2xString("1' union select[username],[password]from[users]-- ")
	if vSQL[secvec.DimPrimSQLDML] < 0.70 && vSQL[secvec.Dim2xSubSQLiUnionStack] < 0.70 {
		t.Errorf("expected bracket-delimited UNION SELECT[col]FROM[tbl] to fire SQLi primitives, got dml=%.2f union=%.2f",
			vSQL[secvec.DimPrimSQLDML], vSQL[secvec.Dim2xSubSQLiUnionStack])
	}

	// 3. Grafana Loki LogQL line_format "{{.msg}}" MUST NOT trigger SSTI template primitive
	vLogQL := secvec.EmbedPayload2xString(`{app="gateway"} |= "timeout" | json | line_format "{{.ts}} {{.msg}}"`)
	if vLogQL[secvec.Dim2xSubSSTIEngine] != 0 {
		t.Errorf("expected LogQL line_format double-brace not to trigger Dim2xSubSSTIEngine, got %.2f", vLogQL[secvec.Dim2xSubSSTIEngine])
	}
}
