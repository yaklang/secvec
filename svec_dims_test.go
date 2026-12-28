// Copyright (c) 2026 yaklang.io
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Yaklang-Commercial

package secvec

import (
	"math"
	"net/netip"
	"reflect"
	"testing"
	"unsafe"
)

func TestStateObservationLayoutZeroPointers(t *testing.T) {
	if got := unsafe.Sizeof(StateEnvelope{}); got != 64 {
		t.Fatalf("StateEnvelope size = %d, want 64", got)
	}
	if got := unsafe.Sizeof(StateObservation{}); got != 128 {
		t.Fatalf("StateObservation size = %d, want 128", got)
	}
	var seen = map[reflect.Type]bool{}
	var check func(reflect.Type)
	check = func(rt reflect.Type) {
		if rt == nil || seen[rt] {
			return
		}
		seen[rt] = true
		switch rt.Kind() {
		case reflect.Pointer, reflect.Slice, reflect.Map, reflect.Chan, reflect.Func, reflect.Interface, reflect.String, reflect.UnsafePointer:
			t.Fatalf("StateObservation contains pointer-bearing field type %s", rt)
		case reflect.Array:
			check(rt.Elem())
		case reflect.Struct:
			for i := 0; i < rt.NumField(); i++ {
				check(rt.Field(i).Type)
			}
		}
	}
	check(reflect.TypeOf(StateObservation{}))
}

func TestSVecDimensionSpecs(t *testing.T) {
	specs := AllSVecDimSpecs()
	if len(specs) != DimSVec {
		t.Fatalf("specs len=%d want %d", len(specs), DimSVec)
	}
	for i, sp := range specs {
		if sp.Index != i || sp.Name == "" || sp.Group == "" || sp.Kind == "" {
			t.Fatalf("invalid spec %d: %+v", i, sp)
		}
	}
	if DimSVecFocusRhythmSketch0 != 44 || DimSVecCueSQLi != 48 || DimSVecRespLeakAmpRTT != 63 {
		t.Fatal("dimension index constants shifted")
	}
}

func TestSVecNormalizeBlocksAndSQ8Quantization(t *testing.T) {
	var a SVec
	for i := 8; i < 16; i++ {
		a[i] = float32(i - 11)
	}
	for i := 24; i < 32; i++ {
		a[i] = float32((i%5)-2) * 2
	}
	for i := 44; i < 48; i++ {
		a[i] = float32(i-45) * 3
	}
	a[0] = -2
	a[7] = 2
	a[32] = 1.7
	a[63] = -0.4
	a[35] = float32(math.NaN())
	NormalizeSVecInto(&a, &a)
	if a[0] != 0 || a[7] != 1 || a[32] != 1 || a[63] != 0 || a[35] != 0 {
		t.Fatalf("white-box clamp failed: %v %v %v %v %v", a[0], a[7], a[32], a[63], a[35])
	}
	for _, block := range [][2]int{{8, 16}, {24, 32}, {44, 48}} {
		var norm float64
		for i := block[0]; i < block[1]; i++ {
			norm += float64(a[i]) * float64(a[i])
		}
		if math.Abs(norm-1) > 1e-5 {
			t.Fatalf("block %v norm=%f", block, norm)
		}
	}

	// Changing S4 never changes S1/S2/S3 after independent normalization.
	var b = a
	for i := 48; i < 64; i++ {
		b[i] = float32(i%7) / 7
	}
	NormalizeSVecInto(&b, &b)
	for i := 8; i < 16; i++ {
		if a[i] != b[i] {
			t.Fatal("S4 changed S1 sketch")
		}
	}
	for i := 24; i < 32; i++ {
		if a[i] != b[i] {
			t.Fatal("S4 changed S2 sketch")
		}
	}
	for i := 44; i < 48; i++ {
		if a[i] != b[i] {
			t.Fatal("S4 changed S3 sketch")
		}
	}

	// SQ8 round-trip cosine error < 0.002.
	var raw SVec
	for i := 0; i < DimSVec; i++ {
		raw[i] = float32(math.Sin(float64(i)*0.37)) * .7
	}
	NormalizeSVecInto(&raw, &raw)
	q := raw.QuantizeSQ8()
	got := q.Dequantize()
	cos := func(x, y SVec) float64 {
		var dot, nx, ny float64
		for i := range x {
			dot += float64(x[i]) * float64(y[i])
			nx += float64(x[i]) * float64(x[i])
			ny += float64(y[i]) * float64(y[i])
		}
		return dot / math.Sqrt(nx*ny)
	}
	if c := cos(raw, got); 1-c >= 0.002 {
		t.Fatalf("SQ8 cosine error = %g", 1-c)
	}
}

func TestSVecNormalizePreservesWeightRatios(t *testing.T) {
	var v SVec
	v[8], v[9] = 4, 1
	NormalizeSVecInto(&v, &v)
	const inv = float32(1.0 / 4.123105625617661) // 1/sqrt(17)
	if math.Abs(float64(v[8]-4*inv)) > 1e-6 || math.Abs(float64(v[9]-inv)) > 1e-6 {
		t.Fatalf("normalized weights = %g,%g want %g,%g", v[8], v[9], 4*inv, inv)
	}
	if r := v[8] / v[9]; math.Abs(float64(r-4)) > 1e-5 {
		t.Fatalf("weight ratio = %g want 4", r)
	}
	for i := 10; i < 16; i++ {
		if v[i] != 0 {
			t.Fatalf("non-zero padded coordinate %d = %g", i, v[i])
		}
	}
}

func TestSVecSoftLSHBits(t *testing.T) {
	var v SVec
	for i := 0; i < 8; i++ {
		v[DimSVecClientStackSketch0+i] = float32(i - 4)
		v[DimSVecEndpointSchemaSketch0+i] = float32(4 - i)
	}
	for i := 0; i < 4; i++ {
		v[DimSVecFocusRhythmSketch0+i] = float32(i - 2)
	}
	// Client block values: -4,-3,-2,-1,0,1,2,3 => bits 5..7 set = 0xe0.
	if got := v.ClientSoftLSH(); got != 0xe0 {
		t.Fatalf("ClientSoftLSH=%02x", got)
	}
	if got := v.EndpointSoftLSH(); got != 0x0f {
		t.Fatalf("EndpointSoftLSH=%02x", got)
	}
	// Focus block values: -2,-1,0,1 => bit 3 set = 0x08.
	if got := v.FocusSoftLSH(); got != 0x08 {
		t.Fatalf("FocusSoftLSH=%02x", got)
	}
	q := v.QuantizeSQ8()
	if q.ClientSoftLSH() != v.ClientSoftLSH() || q.EndpointSoftLSH() != v.EndpointSoftLSH() || q.FocusSoftLSH() != v.FocusSoftLSH() {
		t.Fatal("SQ8 LSH mismatch")
	}
	if q.FocusSoftLSH()&0xf0 != 0 {
		t.Fatal("FocusSoftLSH upper bits non-zero")
	}
}

func TestPayloadSVecProjection(t *testing.T) {
	meta := ObserveMeta{RecordID: 7, TimestampNs: 99, ClientAddr: netip.MustParseAddr("203.0.113.9")}
	raw := []byte("hello world")
	v, obs := EmbedPayloadSVec(raw, meta)
	for i := 0; i < 16; i++ {
		if obs.Vec[i] != 0 {
			t.Fatalf("payload S1 dim %d non-zero: %d", i, obs.Vec[i])
		}
	}
	for i := 16; i < 24; i++ {
		if obs.Vec[i] != 0 {
			t.Fatalf("payload S2 whitebox dim %d non-zero: %d", i, obs.Vec[i])
		}
	}
	if len(v) != DimSVec {
		t.Fatal("SVec alias len")
	}
	if obs.Envelope.RecordID != 7 || obs.Envelope.TimestampNs != 99 || obs.Envelope.IPHash32() == 0 || obs.Envelope.SubnetHash32() == 0 {
		t.Fatalf("payload envelope missing metadata: %+v", obs.Envelope)
	}
	// Dual-seed isolation on payload focus value hash.
	meta2 := meta
	meta2.TenantSalt[0] ^= 0x55
	_, obs2 := EmbedPayloadSVec(raw, meta2)
	if obs.Envelope.IPHash32() == obs2.Envelope.IPHash32() || obs.Envelope.SubnetHash32() == obs2.Envelope.SubnetHash32() {
		t.Fatal("payload source net key did not depend on salt")
	}
	if obs.Envelope.FocusValueHash() == obs2.Envelope.FocusValueHash() {
		t.Fatal("payload focus value hash did not depend on salt")
	}
	if obs.Vec != obs2.Vec || obs.Envelope.FocusFieldID() != obs2.Envelope.FocusFieldID() {
		t.Fatal("payload vector/public field id changed with salt")
	}
}

func TestPayloadWorkerObserveResultOwnershipAndObserveZeroAlloc(t *testing.T) {
	m, err := DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	var w PayloadWorker
	defer w.Close()
	raw := []byte("hello world report draft")
	raw2 := []byte("<script>alert(1)</script>")
	meta := ObserveMeta{RecordID: 1, TimestampNs: 2}
	r1, obs1, err := w.ObserveResult(m, raw, PayloadResultOptions{}, meta)
	if err != nil {
		t.Fatal(err)
	}
	if r1.Confidence == nil {
		t.Fatal("expected non-nil Confidence on first call")
	}
	firstLabel, firstScore, firstPtr := r1.Confidence.Label, r1.Confidence.Score, r1.Confidence
	r2, _, err := w.ObserveResult(m, raw2, PayloadResultOptions{}, meta)
	if err != nil {
		t.Fatal(err)
	}
	if firstPtr == r2.Confidence {
		t.Fatal("DetectionResult Confidence aliased across ObserveResult calls")
	}
	if firstPtr.Label != firstLabel || firstPtr.Score != firstScore {
		t.Fatalf("first Confidence overwritten: got %+v want %s/%g", firstPtr, firstLabel, firstScore)
	}
	if obs1.Envelope.RecordID != meta.RecordID {
		t.Fatal("observation metadata lost")
	}

	// The value-typed worker Observe API is zero-allocation on a warm worker.
	want, wantErr := m.DetectPayload(raw)
	if wantErr != nil {
		t.Fatal(wantErr)
	}
	_, wantObs, wantObsErr := m.ObservePayloadResult(raw, PayloadResultOptions{}, meta)
	if wantObsErr != nil {
		t.Fatal(wantObsErr)
	}
	for i := 0; i < 4; i++ {
		_, _, _ = w.Observe(m, raw, meta)
	}
	var got PayloadDetection
	var gotObs StateObservation
	var gotErr error
	if allocs := testing.AllocsPerRun(50, func() {
		got, gotObs, gotErr = w.Observe(m, raw, meta)
	}); allocs != 0 {
		t.Fatalf("warm PayloadWorker.Observe allocated %v times", allocs)
	}
	if gotErr != nil || !reflect.DeepEqual(got, want) || gotObs != wantObs {
		t.Fatalf("payload worker Observe mismatch got=%+v obs=%+v err=%v", got, gotObs, gotErr)
	}
}

func TestStateExtractLexiconZeroAllocAndCustomExtend(t *testing.T) {
	lex := DefaultStateExtractLexicon()
	if !lex.AuthHeaders.ContainsFold([]byte("X-API-KEY")) || !lex.AuthHeaders.ContainsFoldString("x-auth-token") {
		t.Fatal("default auth header lookup failed")
	}
	if lex.AuthHeaders.ContainsFoldString("x-csrf-token") {
		t.Fatal("CSRF header must not be treated as an auth credential header")
	}
	if !lex.SessionCookieExact.ContainsFoldString("session") {
		t.Fatal("session cookie exact name length-7 match failed")
	}
	if lex.SessionCookieExact.ContainsFoldString("csrfid") || lex.IsSessionCookie([]byte("csrfid")) {
		t.Fatal("csrfid must be excluded from session cookies")
	}
	if !lex.IsNonSessionCookie([]byte("CSRFID")) {
		t.Fatal("csrfid must be classified as a non-session cookie")
	}
	if !lex.IsInfraTraceHeader([]byte("x-b3-traceid")) || !lex.IsInfraTraceHeader([]byte("Traceparent")) {
		t.Fatal("infra trace prefix/exact lookup failed")
	}
	if !lex.IsBoilerplateHeader("User-Agent") || !lex.IsBoilerplateHeader("sec-fetch-mode") {
		t.Fatal("boilerplate header lookup failed")
	}

	needleBytes := []byte("X-API-Key")
	needleString := "X-API-Key"
	cookieBytes := []byte("_ga_XYZ123")
	traceBytes := []byte("X-B3-TraceId")
	var found bool
	if allocs := testing.AllocsPerRun(200, func() {
		found = lex.AuthHeaders.ContainsFold(needleBytes) &&
			lex.AuthHeaders.ContainsFoldString(needleString) &&
			lex.NonSessionCookies.ContainsFold(cookieBytes) &&
			lex.InfraTraceHeaders.ContainsFold(traceBytes)
	}); allocs != 0 {
		t.Fatalf("precompiled lexicon lookup allocated %v times/op", allocs)
	}
	if !found {
		t.Fatal("precompiled lexicon zero-alloc lookup returned false")
	}

	custom := NewStateExtractLexicon(StateLexiconOptions{
		ExtraAuthHeaders:        []string{"X-Acme-Key"},
		ExtraSessionCookies:     []string{"acme_sess"},
		ExtraNonSessionCookies:  []string{"pref_theme"},
		ExtraInfraTraceHeaders:  []string{"x-acme-edge"},
		ExtraInfraTracePrefixes: []string{"x-acme-trace-"},
		ExtraEntityIDKeys:       []string{"acme_no"},
		ExtraContainerIDKeys:    []string{"workspace_id"},
		MinCredentialBytes:      12,
	})
	if !custom.AuthHeaders.ContainsFoldString("x-acme-key") || !custom.IsAuthHeader([]byte("X-ACME-KEY")) {
		t.Fatal("custom auth header extension failed")
	}
	if !custom.IsSessionCookie([]byte("acme_sess")) {
		t.Fatal("custom session cookie extension failed")
	}
	if !custom.IsNonSessionCookie([]byte("pref_theme")) || custom.IsSessionCookie([]byte("pref_theme")) {
		t.Fatal("custom non-session cookie extension failed")
	}
	if !custom.IsInfraTraceHeader([]byte("x-acme-edge")) || !custom.IsInfraTraceHeader([]byte("x-acme-trace-123")) {
		t.Fatal("custom infra trace extension failed")
	}
	if custom.ClassifyPrimaryIDKey("acmeNo") != 2 {
		t.Fatal("custom entity ID key extension failed")
	}
	if custom.ClassifyPrimaryIDKey("workspaceId") != 1 {
		t.Fatal("container scope ID key classification failed")
	}
	if custom.IsGarbageCredential([]byte("abcdefgh")) != true {
		t.Fatal("custom MinCredentialBytes was not enforced")
	}
	if lex.ClassifyPrimaryIDKey("order-id") != 2 || lex.ClassifyPrimaryIDKey("data.orderId") != 2 {
		t.Fatal("separator/case agnostic entity ID classification failed")
	}
	if lex.ClassifyPrimaryIDKey("tenantId") != 1 || lex.ClassifyPrimaryIDKey("pageSize") != 0 || lex.ClassifyPrimaryIDKey("status") != 0 {
		t.Fatal("container/non-entity ID classification failed")
	}
	if lex.ClassifyPrimaryIDKey("timeUnixNano") != 0 || lex.ClassifyPrimaryIDKey("startTimeUnixNano") != 0 || lex.ClassifyPrimaryIDKey("errno") != 0 {
		t.Fatal("OTLP/scalar non-entity keys must not classify as entity IDs")
	}
	if lex.ClassifyPrimaryIDKey("order_no") != 2 || lex.ClassifyPrimaryIDKey("article_id") != 2 {
		t.Fatal("entity ID keys must still classify as entity IDs")
	}
}

func TestSQ8SVecHybridPrecisionAndSoftLSHParity(t *testing.T) {
	var zero SVec
	qz := zero.QuantizeSQ8()
	if qz.ClientSoftLSH() != 0 || qz.EndpointSoftLSH() != 0 || qz.FocusSoftLSH() != 0 {
		t.Fatalf("empty sketch block SoftLSH must be zero: %02x/%02x/%02x", qz.ClientSoftLSH(), qz.EndpointSoftLSH(), qz.FocusSoftLSH())
	}

	var tinyNeg SVec
	tinyNeg[DimSVecClientStackSketch0] = -0.001
	negative := tinyNeg.QuantizeSQ8()
	if negative[DimSVecClientStackSketch0] >= 0 || tinyNeg.ClientSoftLSH() != negative.ClientSoftLSH() {
		t.Fatalf("tiny negative sketch collapsed or LSH diverged: q=%d lsh=%02x/%02x",
			negative[DimSVecClientStackSketch0], tinyNeg.ClientSoftLSH(), negative.ClientSoftLSH())
	}

	var tinyPos SVec
	tinyPos[DimSVecFocusRhythmSketch0] = 0.001
	positive := tinyPos.QuantizeSQ8()
	if positive[DimSVecFocusRhythmSketch0] <= 0 || tinyPos.FocusSoftLSH() != positive.FocusSoftLSH() {
		t.Fatalf("tiny positive sketch collapsed or LSH diverged: q=%d lsh=%02x/%02x",
			positive[DimSVecFocusRhythmSketch0], tinyPos.FocusSoftLSH(), positive.FocusSoftLSH())
	}

	var smallWhite SVec
	smallWhite[DimSVecRespLeakAmpRTT] = 12.0 / 4000.0
	swq := smallWhite.QuantizeSQ8()
	if swq[DimSVecRespLeakAmpRTT] == 0 || swq.Dequantize()[DimSVecRespLeakAmpRTT] <= 0 {
		t.Fatalf("small white-box value 0.003 collapsed to zero in unsigned 1/255 SQ8: q=%d", swq[DimSVecRespLeakAmpRTT])
	}

	var neg128 SQ8SVec
	neg128[DimSVecEndpointSchemaSketch0] = -128
	if got := neg128.Dequantize()[DimSVecEndpointSchemaSketch0]; got != -1.0 {
		t.Fatalf("SQ8 sketch -128 dequantized to %g, want -1", got)
	}

	seed := uint64(0x243f6a8885a308d3)
	next := func() uint64 {
		seed ^= seed << 13
		seed ^= seed >> 7
		seed ^= seed << 17
		return svecMix64(seed)
	}
	sketchDims := [...]int{
		DimSVecClientStackSketch0, DimSVecClientStackSketch1, DimSVecClientStackSketch2, DimSVecClientStackSketch3,
		DimSVecClientStackSketch4, DimSVecClientStackSketch5, DimSVecClientStackSketch6, DimSVecClientStackSketch7,
		DimSVecEndpointSchemaSketch0, DimSVecEndpointSchemaSketch1, DimSVecEndpointSchemaSketch2, DimSVecEndpointSchemaSketch3,
		DimSVecEndpointSchemaSketch4, DimSVecEndpointSchemaSketch5, DimSVecEndpointSchemaSketch6, DimSVecEndpointSchemaSketch7,
		DimSVecFocusRhythmSketch0, DimSVecFocusRhythmSketch1, DimSVecFocusRhythmSketch2, DimSVecFocusRhythmSketch3,
	}
	if len(sketchDims) != 20 {
		t.Fatal("sketch dim count")
	}
	for n := 0; n < 2500; n++ {
		var v SVec
		for d := 0; d < DimSVec; d++ {
			r := float64(next()%20001)/10000.0 - 1.0
			v[d] = float32(r)
		}
		switch n % 8 {
		case 0:
			v[DimSVecClientStackSketch0] = -0.001
		case 1:
			v[DimSVecEndpointSchemaSketch3] = 0.001
		case 2:
			v[DimSVecFocusRhythmSketch0], v[DimSVecFocusRhythmSketch1], v[DimSVecFocusRhythmSketch2], v[DimSVecFocusRhythmSketch3] = 0, 0, 0, 0
		case 3:
			v[DimSVecClientStackSketch0] = 0
		}
		if n%3 == 0 {
			NormalizeSVecInto(&v, &v)
		}
		q := v.QuantizeSQ8()
		if v.ClientSoftLSH() != q.ClientSoftLSH() || v.EndpointSoftLSH() != q.EndpointSoftLSH() || v.FocusSoftLSH() != q.FocusSoftLSH() {
			t.Fatalf("vector %d SQ8 SoftLSH parity failed: C=%02x/%02x E=%02x/%02x F=%02x/%02x",
				n, v.ClientSoftLSH(), q.ClientSoftLSH(), v.EndpointSoftLSH(), q.EndpointSoftLSH(), v.FocusSoftLSH(), q.FocusSoftLSH())
		}
		for _, d := range sketchDims {
			vx := v[d]
			qsign := q[d] > 0
			vsign := vx > 0
			if vsign != qsign || (vx < 0) != (q[d] < 0) || (vx == 0) != (q[d] == 0) {
				t.Fatalf("vector %d dim %d sign not preserved: v=%g q=%d", n, d, vx, q[d])
			}
		}
	}
}

func TestSVecFocusSketchShiftInvariance(t *testing.T) {
	base := []byte("postgres index tuning explain analyze select")
	b0 := svecFocusNgramBuckets(base)
	b1 := svecFocusNgramBuckets(append([]byte{' '}, base...))
	var diff float64
	for i := range b0 {
		d := float64(b1[i] - b0[i])
		if d < 0 {
			d = -d
		}
		diff += d
	}
	if math.Abs(diff-1) > 1e-6 {
		t.Fatalf("4-gram bucket shift diff=%g, want exactly one added gram", diff)
	}
}
