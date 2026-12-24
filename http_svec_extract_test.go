// Copyright (c) 2026 yaklang.io
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Yaklang-Commercial

//go:build minirehs_regions

package secvec

import (
	"context"
	"math"
	"math/bits"
	"net/netip"
	"reflect"
	"strings"
	"testing"
)

func svecTestMeta() ObserveMeta {
	var salt [32]byte
	for i := range salt {
		salt[i] = byte(i*7 + 3)
	}
	return ObserveMeta{
		RecordID:      4242,
		TimestampNs:   1700000000000000000,
		TenantSalt:    salt,
		ClientAddr:    netip.MustParseAddr("203.0.113.17"),
		StatusCode:    200,
		LatencyMs:     42,
		RespLeakScore: 0,
	}
}

func svecSubCosine(a, b []float32) float64 {
	var dot, na, nb float64
	for i := range a {
		dot += float64(a[i]) * float64(b[i])
		na += float64(a[i]) * float64(a[i])
		nb += float64(b[i]) * float64(b[i])
	}
	if na == 0 || nb == 0 {
		return 0
	}
	return dot / math.Sqrt(na*nb)
}

func TestObserveResultParity(t *testing.T) {
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	_, cfg, w := screenWorker(t)
	var ref HTTPRegionWorkspace
	defer ref.Close()
	meta := svecTestMeta()
	reqs := []string{
		"GET / HTTP/1.1\r\nHost: app.invalid\r\n\r\n",
		"GET /api/v1/items?q=book&page=2 HTTP/1.1\r\nHost: app.invalid\r\nUser-Agent: Mozilla/5.0 (X11; Linux x86_64) Chrome/124.0\r\nAccept-Language: en-US,en;q=0.9\r\nAccept: text/html\r\n\r\n",
		"POST /api/v1/orders HTTP/1.1\r\nHost: app.invalid\r\nContent-Type: application/json\r\n\r\n{\"id\":10042,\"name\":\"widget\",\"tags\":[\"a\",\"b\"]}",
		"POST /login HTTP/1.1\r\nHost: app.invalid\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nuser=alice&password=hunter2",
		"POST /upload HTTP/1.1\r\nHost: app.invalid\r\nContent-Type: multipart/form-data; boundary=x\r\n\r\n--x\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.txt\"\r\n\r\nhello\r\n--x--\r\n",
		"GET /search?q=id%27%20OR%201%3D1-- HTTP/1.1\r\nHost: app.invalid\r\nCookie: sid=abc123def456\r\n\r\n",
		"GET /x?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E HTTP/1.1\r\nHost: app.invalid\r\n\r\n",
		"POST /api HTTP/1.1\r\nHost: app.invalid\r\nContent-Type: application/json\r\n\r\n{\"q\":\"test\"}",
		"GET / HTTP/1.1\r\nHost: app.invalid\r\nCookie: k=x|echo 'a'|echo \"b\"\r\n\r\n",
		"POST /x HTTP/1.1\r\nHost: app.invalid\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
		"GET /truncated HTTP/1.1\r\nHost: app.invalid\r\n",
		"",
	}
	for i, text := range reqs {
		raw := []byte(text)
		got, obs, gerr := d.ObserveResultInto(raw, cfg, nil, w, HTTPInputComplete, meta)
		want, werr := d.DetectResultInto(raw, cfg, nil, &ref, HTTPInputComplete)
		if !reflect.DeepEqual(got, want) || (gerr == nil) != (werr == nil) {
			t.Fatalf("ObserveResultInto parity mismatch #%d: got=%+v want=%+v err=%v/%v", i, got, want, gerr, werr)
		}
		if obs.Envelope.RecordID != meta.RecordID || obs.Envelope.TimestampNs != meta.TimestampNs {
			t.Fatalf("meta anchor lost #%d", i)
		}
		for _, input := range []HTTPInputState{HTTPInputUnknown, HTTPInputPartial} {
			got, _, gerr := d.ObserveResultInto(raw, cfg, nil, w, input, meta)
			want, werr := d.DetectResultInto(raw, cfg, nil, &ref, input)
			if !reflect.DeepEqual(got, want) || (gerr == nil) != (werr == nil) {
				t.Fatalf("partial parity mismatch #%d %d", i, input)
			}
		}
		for _, opts := range []HTTPShadowOptions{{Input: HTTPInputComplete}, {Input: HTTPInputComplete, Scores: true}, {Input: HTTPInputPartial}} {
			gr, ga, _, ge := d.ShadowStateInto(raw, cfg, nil, w, opts, meta)
			wr, wa, we := d.ShadowInto(raw, cfg, nil, &ref, opts)
			if !reflect.DeepEqual(gr, wr) || !reflect.DeepEqual(ga, wa) || (ge == nil) != (we == nil) {
				t.Fatalf("ShadowStateInto parity mismatch #%d opts=%+v: got=%+v/%+v want=%+v/%+v err=%v/%v", i, opts, gr, ga, wr, wa, ge, we)
			}
		}
	}
}

func TestSVecSoftLSHStability(t *testing.T) {
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	_, cfg, w := screenWorker(t)
	meta := svecTestMeta()
	baseQuery := "GET /api/v1/items?q=book&page=2 HTTP/1.1\r\nHost: app.invalid\r\nUser-Agent: Mozilla/5.0 Chrome/124.0\r\n\r\n"
	moreQuery := "GET /api/v1/items?q=book&page=2&sort=asc HTTP/1.1\r\nHost: app.invalid\r\nUser-Agent: Mozilla/5.0 Chrome/124.0\r\n\r\n"
	_, a, err := d.ObserveResultInto([]byte(baseQuery), cfg, nil, w, HTTPInputComplete, meta)
	if err != nil {
		t.Fatal(err)
	}
	_, b, err := d.ObserveResultInto([]byte(moreQuery), cfg, nil, w, HTTPInputComplete, meta)
	if err != nil {
		t.Fatal(err)
	}
	va, vb := a.Vec.Dequantize(), b.Vec.Dequantize()
	cos := svecSubCosine(va[DimSVecEndpointSchemaSketch0:DimSVecEndpointSchemaSketch0+8], vb[DimSVecEndpointSchemaSketch0:DimSVecEndpointSchemaSketch0+8])
	if cos < .90 {
		t.Fatalf("S2 optional-param cosine %.4f < 0.90", cos)
	}
	if d := bits.OnesCount8(a.Vec.EndpointSoftLSH() ^ b.Vec.EndpointSoftLSH()); d > 2 {
		t.Fatalf("EndpointSoftLSH hamming distance %d", d)
	}

	headers := "Host: shop.invalid\r\n" +
		"User-Agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36\r\n" +
		"Accept: text/html,application/xhtml+xml\r\n" +
		"Accept-Language: en-US,en;q=0.9\r\n" +
		"Accept-Encoding: gzip, deflate\r\n" +
		"Sec-Fetch-Mode: navigate\r\n" +
		"sec-ch-ua: \"Chromium\";v=\"124\"\r\n"
	req1 := "GET /shop HTTP/1.1\r\n" + headers + "\r\n"
	req2 := "GET /shop HTTP/1.1\r\n" + headers + "Referer: https://shop.invalid/\r\n\r\n"
	// Insertion in the middle also keeps S1 cosine above 0.90.
	midHeaders := "Host: shop.invalid\r\n" +
		"User-Agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36\r\n" +
		"Accept: text/html,application/xhtml+xml\r\n" +
		"Referer: https://shop.invalid/\r\n" +
		"Accept-Language: en-US,en;q=0.9\r\n" +
		"Accept-Encoding: gzip, deflate\r\n" +
		"Sec-Fetch-Mode: navigate\r\n" +
		"sec-ch-ua: \"Chromium\";v=\"124\"\r\n"
	req3 := "GET /shop HTTP/1.1\r\n" + midHeaders + "\r\n"
	_, a, err = d.ObserveResultInto([]byte(req1), cfg, nil, w, HTTPInputComplete, meta)
	if err != nil {
		t.Fatal(err)
	}
	_, b, err = d.ObserveResultInto([]byte(req2), cfg, nil, w, HTTPInputComplete, meta)
	if err != nil {
		t.Fatal(err)
	}
	va, vb = a.Vec.Dequantize(), b.Vec.Dequantize()
	cos = svecSubCosine(va[DimSVecClientStackSketch0:DimSVecClientStackSketch0+8], vb[DimSVecClientStackSketch0:DimSVecClientStackSketch0+8])
	if cos < .90 {
		t.Fatalf("S1 optional-header cosine %.4f < 0.90", cos)
	}
	_, c, err := d.ObserveResultInto([]byte(req3), cfg, nil, w, HTTPInputComplete, meta)
	if err != nil {
		t.Fatal(err)
	}
	vc := c.Vec.Dequantize()
	cos = svecSubCosine(va[DimSVecClientStackSketch0:DimSVecClientStackSketch0+8], vc[DimSVecClientStackSketch0:DimSVecClientStackSketch0+8])
	if cos < .90 {
		t.Fatalf("S1 inserted-header cosine %.4f < 0.90", cos)
	}
}

func TestSVecIDORDynamicIntFocusDifferential(t *testing.T) {
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	_, cfg, w := screenWorker(t)
	meta := svecTestMeta()
	_, o1, err := d.ObserveResultInto([]byte("GET /api/v1/orders/10041 HTTP/1.1\r\nHost: app.invalid\r\n\r\n"), cfg, nil, w, HTTPInputComplete, meta)
	if err != nil {
		t.Fatal(err)
	}
	_, o2, err := d.ObserveResultInto([]byte("GET /api/v1/orders/10042 HTTP/1.1\r\nHost: app.invalid\r\n\r\n"), cfg, nil, w, HTTPInputComplete, meta)
	if err != nil {
		t.Fatal(err)
	}
	if o1.Envelope.ExactRouteKey != o2.Envelope.ExactRouteKey {
		t.Fatal("IDOR route template key differs")
	}
	if o1.Envelope.Flags()&StateFlagHasPrimaryIntID == 0 || o2.Envelope.Flags()&StateFlagHasPrimaryIntID == 0 {
		t.Fatal("missing HasPrimaryIntID flag")
	}
	if o1.Envelope.PrimaryIntID != 10041 || o2.Envelope.PrimaryIntID != 10042 {
		t.Fatalf("primary int ids = %d/%d", o1.Envelope.PrimaryIntID, o2.Envelope.PrimaryIntID)
	}

	var ids [3]uint32
	var vals [3]uint32
	var quotes [3]float32
	for i, q := range []string{"id", "id'", "id''"} {
		raw := []byte("GET /search?q=" + q + " HTTP/1.1\r\nHost: app.invalid\r\n\r\n")
		_, o, err := d.ObserveResultInto(raw, cfg, nil, w, HTTPInputComplete, meta)
		if err != nil {
			t.Fatal(err)
		}
		ids[i] = o.Envelope.FocusFieldID()
		vals[i] = o.Envelope.FocusValueHash()
		quotes[i] = o.Vec.Dequantize()[DimSVecFocusQuoteImbalance]
	}
	if ids[0] == 0 || ids[0] != ids[1] || ids[1] != ids[2] {
		t.Fatalf("focus field id changed across values: %x %x %x", ids[0], ids[1], ids[2])
	}
	if vals[0] == vals[1] || vals[1] == vals[2] || vals[0] == vals[2] {
		t.Fatalf("focus value hash repeated: %x %x %x", vals[0], vals[1], vals[2])
	}
	if !(quotes[1] > quotes[0]+.1) || math.Abs(float64(quotes[1]-quotes[2])) < .08 {
		t.Fatalf("quote oscillation unclear: %v %v %v", quotes[0], quotes[1], quotes[2])
	}
}

func TestSVecDualSeedIsolation(t *testing.T) {
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	_, cfg, w := screenWorker(t)
	raw := []byte("GET /api/v1/orders/10041?q=search HTTP/1.1\r\nHost: app.invalid\r\nAuthorization: Bearer abcdefghijklmnopqrstuvwxyz0123456789\r\nCookie: sid=session-value-1234567890\r\n\r\n")
	metaA := svecTestMeta()
	metaB := metaA
	metaB.TenantSalt[0] ^= 0xff
	metaB.TenantSalt[17] ^= 0x5a
	_, a, err := d.ObserveResultInto(raw, cfg, nil, w, HTTPInputComplete, metaA)
	if err != nil {
		t.Fatal(err)
	}
	_, b, err := d.ObserveResultInto(raw, cfg, nil, w, HTTPInputComplete, metaB)
	if err != nil {
		t.Fatal(err)
	}
	if a.Envelope.SessionHash == b.Envelope.SessionHash || a.Envelope.SessionHash == 0 {
		t.Fatal("SessionHash missing or not keyed by TenantSalt")
	}
	if a.Envelope.SourceNetKey == b.Envelope.SourceNetKey {
		t.Fatal("SourceNetKey not keyed by TenantSalt")
	}
	if a.Envelope.FocusValueHash() == b.Envelope.FocusValueHash() {
		t.Fatal("FocusValueHash not keyed by TenantSalt")
	}
	if a.Vec != b.Vec {
		t.Fatal("SQ8SVec changed with TenantSalt")
	}
	if a.Envelope.ExactRouteKey == 0 || a.Envelope.ExactRouteKey != b.Envelope.ExactRouteKey {
		t.Fatal("ExactRouteKey changed or missing")
	}
	if a.Envelope.FocusFieldID() != b.Envelope.FocusFieldID() {
		t.Fatal("FocusFieldID changed with TenantSalt")
	}
	if a.Envelope.IPHash32() == 0 || a.Envelope.IPHash32() == b.Envelope.IPHash32() ||
		a.Envelope.SubnetHash32() == 0 || a.Envelope.SubnetHash32() == b.Envelope.SubnetHash32() {
		t.Fatal("source IP/subnet hash missing or not keyed")
	}
}

func TestObserveStateZeroAllocAndFlags(t *testing.T) {
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	_, cfg, w := screenWorker(t)
	meta := svecTestMeta()
	clean := []byte("GET /api/v1/items?q=book&page=2 HTTP/1.1\r\nHost: app.invalid\r\nUser-Agent: Mozilla/5.0 Chrome/124.0\r\nAccept-Language: en-US,en;q=0.9\r\nAccept: text/html\r\n\r\n")
	// Warm.
	for i := 0; i < 4; i++ {
		if _, _, err := d.ObserveResultInto(clean, cfg, nil, w, HTTPInputComplete, meta); err != nil {
			t.Fatal(err)
		}
	}
	var res DetectionResult
	var obs StateObservation
	var resErr error
	if allocs := testing.AllocsPerRun(100, func() {
		res, obs, resErr = d.ObserveResultInto(clean, cfg, nil, w, HTTPInputComplete, meta)
	}); allocs != 0 {
		t.Fatalf("warm ObserveResultInto allocated %v times", allocs)
	}
	if resErr != nil || obs.Envelope.Flags()&StateFlagMayResolveBenign == 0 || obs.Envelope.StatusCode() != 200 || obs.Envelope.LatencyMs() != 42 {
		t.Fatalf("clean observation flags wrong: %+v err=%v", obs.Envelope, resErr)
	}

	var adv HTTPShadowDecision
	if allocs := testing.AllocsPerRun(100, func() {
		_, adv, obs, resErr = d.ShadowStateInto(clean, cfg, nil, w, HTTPShadowOptions{Input: HTTPInputComplete}, meta)
	}); allocs != 0 {
		t.Fatalf("warm ShadowStateInto allocated %v times", allocs)
	}

	// Worker InspectState follows the same admission/recycle path.
	planCfg, err := DefaultHTTPScreenConfig()
	if err != nil {
		t.Fatal(err)
	}
	planCfg.Limits.MaxBytes = 1 << 20
	plan, err := NewHTTPPlan(HTTPWorkerConfig{
		Version: 1, Detector: d, Multi: planCfg, MaxRequestBytes: 1 << 20,
	})
	if err != nil {
		t.Fatal(err)
	}
	var worker HTTPWorker
	defer worker.Close()
	ctx := context.Background()
	for i := 0; i < 4; i++ {
		if _, _, err := worker.InspectState(ctx, plan, clean, HTTPShadowOptions{Input: HTTPInputComplete}, meta); err != nil {
			t.Fatal(err)
		}
	}
	var wout HTTPObservation
	var wstate StateObservation
	var werr error
	if allocs := testing.AllocsPerRun(100, func() {
		wout, wstate, werr = worker.InspectState(ctx, plan, clean, HTTPShadowOptions{Input: HTTPInputComplete}, meta)
	}); allocs != 0 {
		t.Fatalf("warm HTTPWorker.InspectState allocated %v times", allocs)
	}
	if werr != nil || !wout.Ran || wout.Alert != res.Alert || wout.Review != res.Review || wstate.Envelope.ExactRouteKey != obs.Envelope.ExactRouteKey {
		t.Fatalf("worker state mismatch out=%+v state=%+v err=%v adv=%+v", wout, wstate, werr, adv)
	}
}

func TestStateShadowRiskNonZeroAndParity(t *testing.T) {
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	_, cfg, w := screenWorker(t)
	var ref HTTPRegionWorkspace
	defer ref.Close()
	meta := svecTestMeta()
	meta.StatusCode = 200
	raw := []byte("GET /search?q=1%27%20OR%201%3D1--%20AND%20SLEEP%285%29 HTTP/1.1\r\nHost: app.invalid\r\n\r\n")
	gr, ga, obs, ge := d.ShadowStateInto(raw, cfg, nil, w, HTTPShadowOptions{Input: HTTPInputComplete}, meta)
	wr, wa, we := d.ShadowInto(raw, cfg, nil, &ref, HTTPShadowOptions{Input: HTTPInputComplete})
	if !reflect.DeepEqual(gr, wr) || !reflect.DeepEqual(ga, wa) || (ge == nil) != (we == nil) {
		t.Fatalf("ShadowStateInto parity mismatch: got=%+v/%+v want=%+v/%+v err=%v/%v", gr, ga, wr, wa, ge, we)
	}
	if risk := obs.Vec.Dequantize()[DimSVecPrimaryRisk]; risk <= 0 {
		t.Fatalf("ShadowStateInto primary risk = %g, want > 0", risk)
	}
	gr, ga, obs, ge = d.ShadowStateInto(raw, cfg, nil, w, HTTPShadowOptions{Input: HTTPInputComplete, Scores: true}, meta)
	wr, wa, we = d.ShadowInto(raw, cfg, nil, &ref, HTTPShadowOptions{Input: HTTPInputComplete, Scores: true})
	if !reflect.DeepEqual(gr, wr) || !reflect.DeepEqual(ga, wa) || (ge == nil) != (we == nil) {
		t.Fatalf("ShadowStateInto scored parity mismatch: err=%v/%v", ge, we)
	}
	if obs.Vec.Dequantize()[DimSVecPrimaryRisk] <= 0 {
		t.Fatal("scored ShadowStateInto primary risk is zero")
	}
}

func stateTest64FieldRequest() []byte {
	var b strings.Builder
	b.WriteString("GET /api/v1/items?")
	for i := 0; i < 64; i++ {
		if i > 0 {
			b.WriteByte('&')
		}
		b.WriteString("p")
		b.WriteString(itoaSmall(i))
		b.WriteString("=value")
		b.WriteString(itoaSmall(i))
	}
	b.WriteString(" HTTP/1.1\r\nHost: app.invalid\r\nUser-Agent: Mozilla/5.0 Chrome/124.0\r\nAccept: text/html\r\n\r\n")
	return []byte(b.String())
}

func TestObserveResult64FieldsZeroAlloc(t *testing.T) {
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	_, cfg, w := screenWorker(t)
	meta := svecTestMeta()
	raw := stateTest64FieldRequest()
	for i := 0; i < 4; i++ {
		if _, _, err := d.ObserveResultInto(raw, cfg, nil, w, HTTPInputComplete, meta); err != nil {
			t.Fatal(err)
		}
	}
	var res DetectionResult
	var obs StateObservation
	var gotErr error
	detectAllocs := testing.AllocsPerRun(50, func() {
		_, _ = d.DetectResultInto(raw, cfg, nil, w, HTTPInputComplete)
	})
	observeAllocs := testing.AllocsPerRun(50, func() {
		res, obs, gotErr = d.ObserveResultInto(raw, cfg, nil, w, HTTPInputComplete, meta)
	})
	if observeAllocs > detectAllocs || observeAllocs != 0 && detectAllocs == 0 {
		t.Fatalf("warm 64-field ObserveResultInto allocations=%v detect=%v", observeAllocs, detectAllocs)
	}
	if gotErr != nil || res.Coverage.Fields < 64 || obs.Envelope.RecordID != meta.RecordID {
		t.Fatalf("64-field observation mismatch fields=%d err=%v", res.Coverage.Fields, gotErr)
	}
}

func TestStateClusterHTTPBlindInjection(t *testing.T) {
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	_, cfg, w := screenWorker(t)
	meta := svecTestMeta()
	sc := NewStateClusterer(DefaultStateClusterConfig())
	vals := []string{"100", "100'", "100''", "100' AND 1=1", "100' AND 1=2", "100'"}
	for i, q := range vals {
		raw := []byte("GET /search?q=" + q + " HTTP/1.1\r\nHost: app.invalid\r\n\r\n")
		_, obs, err := d.ObserveResultInto(raw, cfg, nil, w, HTTPInputComplete, meta)
		if err != nil {
			t.Fatal(err)
		}
		obs.Envelope.RecordID = uint64(i + 1)
		obs.Envelope.TimestampNs = int64(i+1) * int64(1e9)
		obs.Envelope.SessionHash = 42
		sc.Observe(obs)
	}
	var found bool
	for _, s := range sc.Snapshot(1) {
		if s.View == ClusterViewActor && s.Count == 6 {
			found = true
			if s.Std[DimSVecFocusQuoteImbalance] <= .18 {
				t.Fatalf("HTTP quote std = %g", s.Std[DimSVecFocusQuoteImbalance])
			}
			if s.UniqueFocusVals < 4 || s.Peak[DimSVecCueSQLi] <= .20 {
				t.Fatalf("HTTP blind cluster ufv=%d peakSQLi=%g", s.UniqueFocusVals, s.Peak[DimSVecCueSQLi])
			}
		}
	}
	if !found {
		t.Fatal("HTTP blind-injection cluster not found")
	}
}

func BenchmarkHTTPObserveResult64Fields(b *testing.B) {
	d, err := DefaultHTTPDetector()
	if err != nil {
		b.Fatal(err)
	}
	cfg, err := DefaultHTTPScreenConfig()
	if err != nil {
		b.Fatal(err)
	}
	meta := svecTestMeta()
	raw := stateTest64FieldRequest()
	bench := func(name string, fn func(*HTTPRegionWorkspace)) {
		b.Run(name, func(b *testing.B) {
			w := new(HTTPRegionWorkspace)
			defer w.Close()
			for i := 0; i < 4; i++ {
				fn(w)
			}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				fn(w)
			}
		})
	}
	bench("DetectResultInto", func(w *HTTPRegionWorkspace) {
		if _, err := d.DetectResultInto(raw, cfg, nil, w, HTTPInputComplete); err != nil {
			b.Fatal(err)
		}
	})
	bench("ObserveResultInto", func(w *HTTPRegionWorkspace) {
		if _, _, err := d.ObserveResultInto(raw, cfg, nil, w, HTTPInputComplete, meta); err != nil {
			b.Fatal(err)
		}
	})
}

func svecTestObserveHTTP(t *testing.T, d *HTTPDetector, cfg HTTPMultiConfig, w *HTTPRegionWorkspace, raw string, meta ObserveMeta) StateObservation {
	t.Helper()
	_, obs, err := d.ObserveResultInto([]byte(raw), cfg, nil, w, HTTPInputComplete, meta)
	if err != nil {
		t.Fatalf("observe failed: %v", err)
	}
	return obs
}

func TestSVecSessionExtractionAntiPollution(t *testing.T) {
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	_, cfg, w := screenWorker(t)
	meta := svecTestMeta()

	polluted := []string{
		"Cookie: theme=dark; lang=zh-CN; _ga=GA1.2.123456789.123456789",
		"Cookie: csrfid=abcdef1234567890",
		"Authorization: Bearer undefined",
		"Authorization: Bearer null",
		"Authorization: Bearer 0000000000",
	}
	for i, h := range polluted {
		raw := "GET /api/items HTTP/1.1\r\nHost: app.invalid\r\n" + h + "\r\n\r\n"
		obs := svecTestObserveHTTP(t, d, cfg, w, raw, meta)
		if obs.Envelope.Flags()&StateFlagHasSession != 0 || obs.Envelope.SessionHash != 0 {
			t.Fatalf("polluted request #%d extracted session: flags=%#x hash=%x", i, obs.Envelope.Flags(), obs.Envelope.SessionHash)
		}
	}

	valid := []string{
		"Cookie: sessionid=Kq9Zm2Xv7Lp4Rt8Wn3Bc6Yd1",
		"Cookie: acme_custom_v2=J8sQ2mZ7vX4kR9pL3nT6wB5y",
		"X-Token: eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyMTIzIn0.sig_abcdef1234567890",
	}
	var prevHash uint64
	for i, h := range valid {
		raw := "GET /api/items HTTP/1.1\r\nHost: app.invalid\r\n" + h + "\r\n\r\n"
		obs := svecTestObserveHTTP(t, d, cfg, w, raw, meta)
		if obs.Envelope.Flags()&StateFlagHasSession == 0 || obs.Envelope.SessionHash == 0 {
			t.Fatalf("valid credential #%d not extracted: flags=%#x", i, obs.Envelope.Flags())
		}
		if obs.Envelope.SessionHash == prevHash {
			t.Fatalf("valid credential #%d session hash repeated", i)
		}
		prevHash = obs.Envelope.SessionHash
	}

	metaKey := meta
	metaKey.SessionKey = []byte("short-k")
	obs := svecTestObserveHTTP(t, d, cfg, w, "GET /api/items HTTP/1.1\r\nHost: app.invalid\r\n\r\n", metaKey)
	if obs.Envelope.Flags()&StateFlagHasSession == 0 || obs.Envelope.SessionHash == 0 {
		t.Fatalf("host-supplied SessionKey was not trusted: flags=%#x", obs.Envelope.Flags())
	}

	customLex := NewStateExtractLexicon(StateLexiconOptions{ExtraAuthHeaders: []string{"x-acme-key"}})
	acmeRaw := "GET /api/items HTTP/1.1\r\nHost: app.invalid\r\nX-Acme-Key: AcMeToken1234567890abcdef\r\n\r\n"
	if o := svecTestObserveHTTP(t, d, cfg, w, acmeRaw, meta); o.Envelope.Flags()&StateFlagHasSession != 0 {
		t.Fatal("default lexicon unexpectedly accepted custom auth header")
	}
	metaCustom := meta
	metaCustom.Lexicon = customLex
	if o := svecTestObserveHTTP(t, d, cfg, w, acmeRaw, metaCustom); o.Envelope.Flags()&StateFlagHasSession == 0 || o.Envelope.SessionHash == 0 {
		t.Fatal("custom lexicon via ObserveMeta.Lexicon did not extract session")
	}
}

func TestSVecExactRouteKeyHostAndOverrideIsolation(t *testing.T) {
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	_, cfg, w := screenWorker(t)
	meta := svecTestMeta()
	obsBlog := svecTestObserveHTTP(t, d, cfg, w, "GET /api/items HTTP/1.1\r\nHost: blog.example.com\r\n\r\n", meta)
	obsPay := svecTestObserveHTTP(t, d, cfg, w, "GET /api/items HTTP/1.1\r\nHost: pay-admin.example.com\r\n\r\n", meta)
	if obsBlog.Envelope.ExactRouteKey == obsPay.Envelope.ExactRouteKey || obsBlog.Envelope.ExactRouteKey == 0 {
		t.Fatalf("host did not isolate exact route key: %x vs %x", obsBlog.Envelope.ExactRouteKey, obsPay.Envelope.ExactRouteKey)
	}
	for i := DimSVecActionMutability; i < DimSVecActionMutability+8; i++ {
		if obsBlog.Vec[i] != obsPay.Vec[i] {
			t.Fatalf("host leaked into portable S2 dim %d: %d vs %d", i, obsBlog.Vec[i], obsPay.Vec[i])
		}
	}

	obsPort80 := svecTestObserveHTTP(t, d, cfg, w, "GET /api/items HTTP/1.1\r\nHost: blog.example.com:80\r\n\r\n", meta)
	obsPort443 := svecTestObserveHTTP(t, d, cfg, w, "GET /api/items HTTP/1.1\r\nHost: blog.example.com:443\r\n\r\n", meta)
	if obsBlog.Envelope.ExactRouteKey != obsPort80.Envelope.ExactRouteKey || obsBlog.Envelope.ExactRouteKey != obsPort443.Envelope.ExactRouteKey {
		t.Fatal("default host ports did not normalize identically")
	}

	obsDel := svecTestObserveHTTP(t, d, cfg, w, "GET /api/items HTTP/1.1\r\nHost: blog.example.com\r\nX-HTTP-Method-Override: DELETE\r\n\r\n", meta)
	if obsDel.Envelope.ExactRouteKey == obsBlog.Envelope.ExactRouteKey {
		t.Fatal("X-HTTP-Method-Override did not separate ExactRouteKey")
	}
	vBlog, vDel := obsBlog.Vec.Dequantize(), obsDel.Vec.Dequantize()
	if vDel[DimSVecActionMutability] <= vBlog[DimSVecActionMutability] {
		t.Fatalf("method override did not raise action mutability: %g <= %g", vDel[DimSVecActionMutability], vBlog[DimSVecActionMutability])
	}

	metaR1 := meta
	metaR1.RouteKey = "/order.OrderService/GetOrder"
	metaR2 := meta
	metaR2.RouteKey = "/order.OrderService/ListOrders"
	obsR1 := svecTestObserveHTTP(t, d, cfg, w, "POST /anything HTTP/1.1\r\nHost: a.example.com\r\n\r\n", metaR1)
	obsR1b := svecTestObserveHTTP(t, d, cfg, w, "POST /other HTTP/1.1\r\nHost: b.example.com\r\n\r\n", metaR1)
	obsR2 := svecTestObserveHTTP(t, d, cfg, w, "POST /anything HTTP/1.1\r\nHost: a.example.com\r\n\r\n", metaR2)
	if obsR1.Envelope.ExactRouteKey != obsR1b.Envelope.ExactRouteKey {
		t.Fatal("explicit RouteKey must override host/path")
	}
	if obsR1.Envelope.ExactRouteKey == obsR2.Envelope.ExactRouteKey {
		t.Fatal("distinct explicit RouteKeys collided")
	}
}

func TestSVecPrimaryIntIDCamelCaseAndPriority(t *testing.T) {
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	_, cfg, w := screenWorker(t)
	meta := svecTestMeta()
	cases := []struct {
		raw  string
		want int64
		has  bool
	}{
		{"GET /api/items?orderId=10005 HTTP/1.1\r\nHost: app.invalid\r\n\r\n", 10005, true},
		{"GET /api/items?userId=88 HTTP/1.1\r\nHost: app.invalid\r\n\r\n", 88, true},
		{"GET /api/items?invoiceNo=9001 HTTP/1.1\r\nHost: app.invalid\r\n\r\n", 9001, true},
		{"GET /api/items?page=2&pageSize=20&status=1 HTTP/1.1\r\nHost: app.invalid\r\n\r\n", 0, false},
		{"POST /api/items HTTP/1.1\r\nHost: app.invalid\r\nContent-Type: application/json\r\n\r\n{\"tenantId\":42,\"orderId\":10005}", 10005, true},
		{"GET /tenants/42/orders/10005 HTTP/1.1\r\nHost: app.invalid\r\n\r\n", 10005, true},
	}
	for i, tc := range cases {
		obs := svecTestObserveHTTP(t, d, cfg, w, tc.raw, meta)
		has := obs.Envelope.Flags()&StateFlagHasPrimaryIntID != 0
		if has != tc.has || obs.Envelope.PrimaryIntID != tc.want {
			t.Fatalf("case %d: has=%v id=%d, want has=%v id=%d", i, has, obs.Envelope.PrimaryIntID, tc.has, tc.want)
		}
	}
}

func TestObserveMetaTrustedProxyHeaders(t *testing.T) {
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	_, cfg, w := screenWorker(t)
	raw := "GET /api/items HTTP/1.1\r\nHost: app.invalid\r\nX-Forwarded-For: 203.0.113.9\r\n\r\n"
	meta := svecTestMeta()
	meta.ClientAddr = netip.MustParseAddr("127.0.0.1")
	xf := netip.MustParseAddr("203.0.113.9")
	wantLoop := svecSourceNetKey(meta.TenantSalt, meta.ClientAddr)
	wantXFF := svecSourceNetKey(meta.TenantSalt, xf)

	obsUntrusted := svecTestObserveHTTP(t, d, cfg, w, raw, meta)
	if obsUntrusted.Envelope.SourceNetKey != wantLoop || obsUntrusted.Envelope.SourceNetKey == wantXFF {
		t.Fatal("X-Forwarded-For leaked into SourceNetKey while TrustProxyHeaders=false")
	}
	metaTrusted := meta
	metaTrusted.TrustProxyHeaders = true
	obsTrusted := svecTestObserveHTTP(t, d, cfg, w, raw, metaTrusted)
	if obsTrusted.Envelope.SourceNetKey != wantXFF {
		t.Fatalf("trusted proxy XFF not used: got %x want %x", obsTrusted.Envelope.SourceNetKey, wantXFF)
	}
	// A public direct client always remains authoritative.
	metaPublic := metaTrusted
	metaPublic.ClientAddr = netip.MustParseAddr("198.51.100.77")
	wantPublic := svecSourceNetKey(metaPublic.TenantSalt, metaPublic.ClientAddr)
	if got := svecTestObserveHTTP(t, d, cfg, w, raw, metaPublic).Envelope.SourceNetKey; got != wantPublic {
		t.Fatal("public direct ClientAddr was overridden by proxy header")
	}
	// Empty direct address uses the trusted proxy header only when enabled.
	metaEmpty := meta
	metaEmpty.ClientAddr = netip.Addr{}
	if got := svecTestObserveHTTP(t, d, cfg, w, raw, metaEmpty).Envelope.SourceNetKey; got != 0 {
		t.Fatal("untrusted empty ClientAddr produced SourceNetKey")
	}
	metaEmpty.TrustProxyHeaders = true
	if got := svecTestObserveHTTP(t, d, cfg, w, raw, metaEmpty).Envelope.SourceNetKey; got != wantXFF {
		t.Fatal("trusted proxy header not used for empty ClientAddr")
	}
}

func TestSVecFocusBoundGenreAntiShielding(t *testing.T) {
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	_, cfg, w := screenWorker(t)
	meta := svecTestMeta()
	prose := strings.Repeat("This is a long benign editorial paragraph explaining routine maintenance and operational best practices in detail. ", 8)
	body := `{"bio":"` + prose + `"}`
	raw := "POST /api/comment?reply_to=100%27+AND+1%3D1-- HTTP/1.1\r\nHost: app.invalid\r\nContent-Type: application/json\r\nContent-Length: " + itoaSmall(len(body)) + "\r\n\r\n" + body
	obs := svecTestObserveHTTP(t, d, cfg, w, raw, meta)
	v := obs.Vec.Dequantize()
	if v[DimSVecGenreProse] >= .30 {
		t.Fatalf("suspicious focus field was whitewashed by body prose: prose=%g locRole=%g", v[DimSVecGenreProse], v[DimSVecFocusLocRole])
	}

	clean := "GET /api/items HTTP/1.1\r\nHost: app.invalid\r\nCookie: connect.sid=s%3Aabc123XYZ456%3D%3D\r\nAuthorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyMTIzIn0.abcdef123456\r\n\r\n"
	cleanObs := svecTestObserveHTTP(t, d, cfg, w, clean, meta)
	mask := cleanObs.Envelope.EncodingMask()
	if mask&(StateEncodingURL|StateEncodingNestedURL|StateEncodingBase64Param|StateEncodingBackslashUnicode) != 0 {
		t.Fatalf("ambient credential encoding polluted clean request mask: %#x", mask)
	}
}

func TestSVecHPPDedupOmittedBudgetJSONEscapeAndCDNHeaders(t *testing.T) {
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	_, cfg, w := screenWorker(t)
	meta := svecTestMeta()

	bodyEsc := `{"text":"He said \"hello\" and \"world\" and \"again\" without breakout"}`
	rawEsc := "POST /api/items HTTP/1.1\r\nHost: app.invalid\r\nContent-Type: application/json\r\nContent-Length: " + itoaSmall(len(bodyEsc)) + "\r\n\r\n" + bodyEsc
	obsEsc := svecTestObserveHTTP(t, d, cfg, w, rawEsc, meta)
	vEsc := obsEsc.Vec.Dequantize()
	if vEsc[DimSVecFocusQuoteImbalance] >= .30 {
		t.Fatalf("HTTP JSON escaped quotes inflated FocusQuoteImbalance: %g", vEsc[DimSVecFocusQuoteImbalance])
	}

	// HPP joined views must not triple-count parameters in S2.
	hppRaw := "GET /search?q=1%27OR&q=%271%3D%271--&x=1 HTTP/1.1\r\nHost: app.invalid\r\n\r\n"
	hpp := svecTestObserveHTTP(t, d, cfg, w, hppRaw, meta)
	if hpp.Envelope.EncodingMask()&StateEncodingHPPMerged == 0 {
		t.Fatal("test request did not trigger HPP joined view")
	}
	wantParamLog := float32(math.Log1p(3) / math.Log1p(64))
	gotParamLog := hpp.Vec.Dequantize()[DimSVecParamCountLog]
	if math.Abs(float64(gotParamLog-wantParamLog)) > .02 {
		t.Fatalf("HPP joined param double-counted in S2: got %g want %g", gotParamLog, wantParamLog)
	}

	// Over-budget omitted fields lock the observation incomplete and non-benign.
	cfgTiny := cfg
	cfgTiny.Limits.MaxRegions = 1
	omitted := svecTestObserveHTTP(t, d, cfgTiny, w, "GET /api/items?a=1&b=2&c=3 HTTP/1.1\r\nHost: app.invalid\r\n\r\n", meta)
	if omitted.Envelope.Flags()&StateFlagIncomplete == 0 || omitted.Envelope.Flags()&StateFlagMayResolveBenign != 0 {
		t.Fatalf("omitted over-budget request flags wrong: %#x", omitted.Envelope.Flags())
	}

	// Escaped JSON quotes are literal quote text, not unclosed syntax delimiters.
	jsonRaw := []byte(`{"text":"say \"hello\" and \"world\" and \"again\" without breakout"}`)
	if m := svecComputeMorphContainer(jsonRaw, true); m.quoteImbalance >= .30 {
		t.Fatalf("JSON escaped quotes inflated morph quote imbalance: %g", m.quoteImbalance)
	}
	if q, _, _ := svecDecodedFocusDelimiters([]byte(`\"hello\" \"world\"`), true); q >= .30 {
		t.Fatalf("JSON escaped quotes inflated decoded quote imbalance: %g", q)
	}

	// CDN / gateway / mesh trace headers must not perturb ClientSoftLSH.
	base := "GET /api/items?q=book HTTP/1.1\r\nHost: app.invalid\r\nUser-Agent: Mozilla/5.0 Chrome/124.0\r\nAccept-Language: en-US\r\n"
	obsBase := svecTestObserveHTTP(t, d, cfg, w, base+"\r\n", meta)
	traced := base + "Cf-Ray: 8a1b2c3d4e5f6a7b-SJC\r\nX-Amzn-Trace-Id: Root=1-abc-123\r\nTraceparent: 00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01\r\nX-B3-TraceId: 80f198ee56343ba864fe8b2a57d3eff7\r\nX-Envoy-Request-Id: req-envoy-1\r\nX-Request-Id: req-123\r\n\r\n"
	obsTraced := svecTestObserveHTTP(t, d, cfg, w, traced, meta)
	if obsBase.Vec.ClientSoftLSH() != obsTraced.Vec.ClientSoftLSH() {
		t.Fatalf("CDN trace headers altered ClientSoftLSH: %02x vs %02x", obsBase.Vec.ClientSoftLSH(), obsTraced.Vec.ClientSoftLSH())
	}
	vb, vt := obsBase.Vec.Dequantize(), obsTraced.Vec.Dequantize()
	if vb[DimSVecHeaderCountLog] != vt[DimSVecHeaderCountLog] {
		t.Fatalf("CDN trace headers counted in client header count: %g vs %g", vb[DimSVecHeaderCountLog], vt[DimSVecHeaderCountLog])
	}
}

func TestHTTPObserveVsShadowStateOutcomeParity(t *testing.T) {
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	_, cfg, w := screenWorker(t)
	meta := svecTestMeta()
	requests := []string{
		"GET /api/items?q=book HTTP/1.1\r\nHost: app.invalid\r\n\r\n",
		"POST /api/items HTTP/1.1\r\nHost: app.invalid\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}",
		"GET /api/items HTTP/9.9\r\nHost: app.invalid\r\n\r\n",
		"NOT-A-VALID REQUEST LINE\r\n\r\n",
	}
	for i, raw := range requests {
		for _, input := range []HTTPInputState{HTTPInputComplete, HTTPInputPartial, HTTPInputUnknown} {
			_, obs1, err1 := d.ObserveResultInto([]byte(raw), cfg, nil, w, input, meta)
			_, _, obs2, err2 := d.ShadowStateInto([]byte(raw), cfg, nil, w, HTTPShadowOptions{Input: input}, meta)
			if obs1.Envelope.Flags() != obs2.Envelope.Flags() {
				t.Fatalf("request #%d input=%d observe/shadow outcome flags differ: %#x vs %#x (errs %v/%v)",
					i, input, obs1.Envelope.Flags(), obs2.Envelope.Flags(), err1, err2)
			}
			if input != HTTPInputComplete && obs1.Envelope.Flags()&StateFlagIncomplete == 0 {
				t.Fatalf("request #%d input=%d did not mark incomplete", i, input)
			}
			if i >= 2 && obs1.Envelope.Flags()&StateFlagProtocolAnomaly == 0 {
				t.Fatalf("request #%d input=%d unsupported/malformed line missed ProtocolAnomaly: %#x", i, input, obs1.Envelope.Flags())
			}
		}
	}
}
