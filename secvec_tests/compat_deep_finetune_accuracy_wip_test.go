//go:build secvec_accuracy_wip

package secvec_tests

import (
	"fmt"
	"github.com/yaklang/secvec"
	"testing"
)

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
