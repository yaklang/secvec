//go:build minirehs_regions && !race

package secvec

import "testing"

// TestStage2OptimizationZeroAllocHotPaths enforces strictly 0 heap
// allocations/op across all Stage 2 HTTP observation hot paths. This test is
// excluded under -race because Go ThreadSanitizer injects nondeterministic
// heap allocations during deep Ragel/HPP frames.
func TestStage2OptimizationZeroAllocHotPaths(t *testing.T) {
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := DefaultHTTPScreenConfig()
	if err != nil {
		t.Fatal(err)
	}
	customLex := stage2CustomLexicon()
	cases := append(stage2BuildHTTPCases(t), stage2LoadFlowCases(t)...)

	zeroAllocCases := map[string]bool{
		"clean-rest-get-uuid":                    true,
		"clean-rest-get-int":                     true,
		"clean-rest-get-alpha":                   true,
		"param-dashed-nonuuid-36b":               true,
		"params-24-topk-replacement":             true,
		"params-20-hpp-duplicates":               true,
		"json-post-900b-escapes-percent-b64":     true,
		"cookies-multi-mix-low-session-custom":   true,
		"ua-chrome-short":                        true,
		"ua-chrome-long":                         true,
		"ua-firefox-short":                       true,
		"ua-firefox-long":                        true,
		"ua-safari-short":                        true,
		"ua-safari-long":                         true,
		"ua-mobile-short":                        true,
		"ua-mobile-long":                         true,
		"ua-bot-short":                           true,
		"ua-bot-long":                            true,
		"ua-cli-short":                           true,
		"ua-cli-long":                            true,
		"route-long-over-80b":                    true,
		"route-short-under-80b":                  true,
		"param-name-long-over-32b":               true,
		"param-name-short-under-32b":             true,
		"same-name-query-body-header-cookie":     true,
		"same-name-query-header-cookie":          true,
		"cdn-trace-headers":                      true,
		"x-request-id-only":                      true,
		"xff-trust-false":                        true,
		"xff-trust-true":                         true,
		"method-override-patch":                  true,
		"custom-lexicon-default":                 true,
		"custom-lexicon-custom":                  true,
		"custom-lexicon-switched-rounds":         true,
		"custom-lexicon-switched-rounds-session": true,
		"status-401-auth-fail":                   true,
		"status-404-missing":                     true,
		"status-500-error":                       true,
	}

	warm := new(HTTPRegionWorkspace)
	defer warm.Close()
	checkedZeroAlloc := 0
	for ci := range cases {
		tc := &cases[ci]
		if !zeroAllocCases[tc.name] {
			continue
		}
		checkedZeroAlloc++
		meta := stage2MetaForRound(tc.meta, ci, 3, customLex, tc.switchLexicon)
		if _, _, err := d.ObserveResultInto(tc.raw, cfg, nil, warm, HTTPInputComplete, meta); err != nil {
			t.Fatalf("warm observe case %q: %v", tc.name, err)
		}
		warmRes, err := d.DetectResultInto(tc.raw, cfg, nil, warm, HTTPInputComplete)
		if err != nil {
			t.Fatalf("warm detect case %q: %v", tc.name, err)
		}
		if _, _, _, err := d.ShadowStateInto(tc.raw, cfg, nil, warm, HTTPShadowOptions{Input: HTTPInputComplete}, meta); err != nil {
			t.Fatalf("warm shadow case %q: %v", tc.name, err)
		}
		if _, _, err := d.ShadowInto(tc.raw, cfg, nil, warm, HTTPShadowOptions{Input: HTTPInputComplete}); err != nil {
			t.Fatalf("warm shadow base case %q: %v", tc.name, err)
		}
		var gotErr error
		detectAllocs := testing.AllocsPerRun(10, func() {
			_, gotErr = d.DetectResultInto(tc.raw, cfg, nil, warm, HTTPInputComplete)
		})
		if gotErr != nil {
			t.Fatalf("DetectResultInto case %q err=%v", tc.name, gotErr)
		}
		// DetectResultInto allocates one caller-owned Evidence.Field record when
		// Alert or Review fires; clean cases must stay strictly 0 allocs/op.
		maxDetectAllocs := 0.0
		if warmRes.Alert || warmRes.Review {
			maxDetectAllocs = 1.0
		}
		if detectAllocs > maxDetectAllocs {
			t.Fatalf("DetectResultInto case %q allocated %v times/op, want <= %v (alert=%v review=%v)", tc.name, detectAllocs, maxDetectAllocs, warmRes.Alert, warmRes.Review)
		}
		observeAllocs := testing.AllocsPerRun(10, func() {
			_, _, gotErr = d.ObserveResultInto(tc.raw, cfg, nil, warm, HTTPInputComplete, meta)
		})
		if gotErr != nil {
			t.Fatalf("ObserveResultInto case %q err=%v", tc.name, gotErr)
		}
		if observeAllocs != detectAllocs {
			t.Fatalf("ObserveResultInto case %q allocated %v times/op, want == detectAllocs (%v)", tc.name, observeAllocs, detectAllocs)
		}
		shadowBaseAllocs := testing.AllocsPerRun(10, func() {
			_, _, gotErr = d.ShadowInto(tc.raw, cfg, nil, warm, HTTPShadowOptions{Input: HTTPInputComplete})
		})
		if gotErr != nil {
			t.Fatalf("ShadowInto case %q err=%v", tc.name, gotErr)
		}
		if shadowBaseAllocs != 0 {
			t.Fatalf("ShadowInto case %q allocated %v times/op, want 0", tc.name, shadowBaseAllocs)
		}
		shadowStateAllocs := testing.AllocsPerRun(10, func() {
			_, _, _, gotErr = d.ShadowStateInto(tc.raw, cfg, nil, warm, HTTPShadowOptions{Input: HTTPInputComplete}, meta)
		})
		if gotErr != nil {
			t.Fatalf("ShadowStateInto case %q err=%v", tc.name, gotErr)
		}
		if shadowStateAllocs != 0 {
			t.Fatalf("ShadowStateInto case %q allocated %v times/op, want 0", tc.name, shadowStateAllocs)
		}
	}
	if checkedZeroAlloc != len(zeroAllocCases) {
		t.Fatalf("zero-allocation coverage matched %d cases want %d", checkedZeroAlloc, len(zeroAllocCases))
	}
}
