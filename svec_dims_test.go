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
		_, _ = w.Detect(m, raw)
		_, _, _ = w.Observe(m, raw, meta)
	}
	detectAllocs := testing.AllocsPerRun(50, func() {
		_, _ = w.Detect(m, raw)
	})
	var got PayloadDetection
	var gotObs StateObservation
	var gotErr error
	if allocs := testing.AllocsPerRun(50, func() {
		got, gotObs, gotErr = w.Observe(m, raw, meta)
	}); allocs > detectAllocs {
		t.Fatalf("warm PayloadWorker.Observe allocated %v times (detect=%v)", allocs, detectAllocs)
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

// ==================== Frozen pre-optimization morphology reference ====================

func refSVecClamp01(x float64) float32 {
	if math.IsNaN(x) || x <= 0 {
		return 0
	}
	if x >= 1 {
		return 1
	}
	return float32(x)
}

func refSVecShannonBits(freq *[256]uint32, total int) float64 {
	if total <= 0 {
		return 0
	}
	n := float64(total)
	var h float64
	for i := 0; i < 256; i++ {
		c := freq[i]
		if c == 0 {
			continue
		}
		p := float64(c) / n
		h -= p * math.Log2(p)
	}
	return h
}

func refSVecNumericPurity(b []byte) float32 {
	if len(b) == 0 {
		return 0
	}
	i := 0
	if b[0] == '-' || b[0] == '+' {
		i++
		if i == len(b) {
			return 0
		}
	}
	digits, dots := 0, 0
	dotPos := 0
	for ; i < len(b); i++ {
		c := b[i]
		if c >= '0' && c <= '9' {
			digits++
		} else if c == '.' && dots == 0 {
			dots++
			dotPos = digits
		} else {
			return 0
		}
	}
	if digits == 0 || dots > 1 || dots == 1 && (dotPos == 0 || dotPos == digits) {
		return 0
	}
	return 1
}

func refSVecAlphaIdentPurity(b []byte) float32 {
	if len(b) == 0 {
		return 0
	}
	first := b[0]
	if !((first >= 'a' && first <= 'z') || (first >= 'A' && first <= 'Z') || first == '_') {
		return 0
	}
	valid := 0
	for i := 0; i < len(b); i++ {
		c := b[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.' {
			valid++
		}
	}
	if valid == len(b) {
		return 1
	}
	return float32(valid) / float32(len(b))
}

func refSVecIsHexBytes(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	for _, c := range b {
		if unhex(c) < 0 {
			return false
		}
	}
	return true
}

func refSVecUUIDLike(b []byte) bool {
	if len(b) != 36 {
		return false
	}
	for i, c := range b {
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		default:
			if unhex(c) < 0 {
				return false
			}
		}
	}
	return true
}

func refSVecHashLike(b []byte) float32 {
	if refSVecUUIDLike(b) || len(b) >= 16 && len(b) <= 128 && refSVecIsHexBytes(b) {
		return 1
	}
	return 0
}

func refSVecTokenQuality(b []byte) float32 {
	if len(b) == 0 {
		return 0
	}
	var freq [256]uint32
	distinct := 0
	hasLower, hasUpper, hasDigit, hasSym := false, false, false, false
	for _, c := range b {
		if freq[c] == 0 {
			distinct++
		}
		freq[c]++
		switch {
		case c >= 'a' && c <= 'z':
			hasLower = true
		case c >= 'A' && c <= 'Z':
			hasUpper = true
		case c >= '0' && c <= '9':
			hasDigit = true
		default:
			hasSym = true
		}
	}
	entropy := refSVecShannonBits(&freq, len(b)) / 6.0
	if entropy > 1 {
		entropy = 1
	}
	classes := 0
	if hasLower {
		classes++
	}
	if hasUpper {
		classes++
	}
	if hasDigit {
		classes++
	}
	if hasSym {
		classes++
	}
	distinctScore := float64(min(distinct, 8)) / 8.0
	lenScore := float64(min(len(b), 24)) / 24.0
	score := .55*entropy + .25*distinctScore + .10*(float64(classes)/4.0) + .25*lenScore
	return refSVecClamp01(score)
}

func refSVecProseScore(n, letters, spaces, digits, symbols int) float32 {
	if n == 0 {
		return 0
	}
	ratio := float64(letters+spaces) / float64(n)
	symDensity := float64(symbols) / float64(n)
	score := ratio * .75
	if spaces > 0 && symbols == 0 {
		score += .25
	} else if spaces > 0 && symDensity < .12 {
		score += .15
	}
	score -= symDensity * 1.2
	if digits > letters && letters > 0 {
		score -= .15
	}
	if letters == 0 {
		score = 0
	}
	return refSVecClamp01(score)
}

func refSVecEntropyJump(raw []byte) float32 {
	n := len(raw)
	if n < 8 {
		return 0
	}
	var maxH, minH float64
	first := true
	const win = 24
	limit := min(n, 768)
	for start := 0; start < limit; start += win {
		end := min(n, start+win)
		if end-start < 4 {
			break
		}
		var freq [256]uint32
		for _, c := range raw[start:end] {
			freq[c]++
		}
		h := refSVecShannonBits(&freq, end-start)
		if first {
			maxH, minH, first = h, h, false
			continue
		}
		if h > maxH {
			maxH = h
		}
		if h < minH {
			minH = h
		}
	}
	if first {
		return 0
	}
	return refSVecClamp01((maxH - minH) / 4.0)
}

func refSVecBracketScore(raw []byte) float32 {
	if len(raw) == 0 {
		return 0
	}
	depth, maxDepth := 0, 0
	total, unmatched := 0, 0
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c == '%' && i+2 < len(raw) {
			n1 := unhex(raw[i+1])
			n2 := unhex(raw[i+2])
			if n1 >= 0 && n2 >= 0 {
				c = byte(n1<<4 | n2)
				i += 2
			}
		}
		switch c {
		case '(', '[', '{':
			total++
			depth++
			if depth > maxDepth {
				maxDepth = depth
			}
		case ')', ']', '}':
			total++
			if depth > 0 {
				depth--
			} else {
				unmatched++
			}
		}
	}
	if depth > 0 {
		unmatched += depth
	}
	if total == 0 {
		return 0
	}
	imb := min(unmatched, 4)
	return refSVecClamp01(.14*float64(min(maxDepth, 4)) + .28*float64(imb))
}

func refSVecQuoteImbalanceMetric(decodedLen, single, double, tick int) float32 {
	totalQuotes := single + double + tick
	if decodedLen <= 0 || totalQuotes == 0 {
		return 0
	}
	score := float64(totalQuotes) / math.Max(float64(decodedLen), 8.0) * 2.4
	unclosed := (single&1) == 1 || (double&1) == 1 || (tick&1) == 1
	if unclosed {
		score += .58
	} else if score > .42 {
		score = .42
	}
	return refSVecClamp01(score)
}

type refSVecDecodedFocusChar struct {
	b            byte
	next         int
	hasPct       bool
	literalQuote bool
	nonASCII     bool
	whitespace   bool
}

func refSVecNextFocusChar(raw []byte, i int, isJSON bool) refSVecDecodedFocusChar {
	c := raw[i]
	if c == '%' && i+2 < len(raw) {
		n1 := unhex(raw[i+1])
		n2 := unhex(raw[i+2])
		if n1 >= 0 && n2 >= 0 {
			return refSVecDecodedFocusChar{b: byte(n1<<4 | n2), next: i + 3, hasPct: true}
		}
	}
	if isJSON && c == '\\' && i+1 < len(raw) {
		switch raw[i+1] {
		case '"':
			return refSVecDecodedFocusChar{b: '"', next: i + 2, literalQuote: true}
		case '\\':
			return refSVecDecodedFocusChar{b: '\\', next: i + 2}
		case '/':
			return refSVecDecodedFocusChar{b: '/', next: i + 2}
		case 'b', 'f', 'n', 'r', 't':
			return refSVecDecodedFocusChar{b: ' ', next: i + 2, whitespace: true}
		case 'u', 'U':
			nibbles := 4
			if raw[i+1] == 'U' {
				nibbles = 8
			}
			if i+1+nibbles < len(raw) {
				var cp uint32
				ok := true
				for j := 0; j < nibbles; j++ {
					h := unhex(raw[i+2+j])
					if h < 0 {
						ok = false
						break
					}
					cp = cp<<4 | uint32(h)
				}
				if ok {
					if cp < 0x80 {
						return refSVecDecodedFocusChar{b: byte(cp), next: i + 2 + nibbles}
					}
					return refSVecDecodedFocusChar{nonASCII: true, next: i + 2 + nibbles}
				}
			}
		}
	}
	return refSVecDecodedFocusChar{b: c, next: i + 1}
}

func refSVecIsB64Byte(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '+' || c == '/' || c == '-' || c == '_' || c == '='
}

func refSVecBackslashUnicodeCP(raw []byte, i int) (uint32, bool) {
	if i >= len(raw) {
		return 0, false
	}
	nibbles := 4
	if raw[i] == 'U' && i+8 < len(raw) {
		nibbles = 8
	}
	if i+nibbles >= len(raw) {
		return 0, false
	}
	var cp uint32
	for j := 0; j < nibbles; j++ {
		h := unhex(raw[i+1+j])
		if h < 0 {
			return 0, false
		}
		cp = cp<<4 | uint32(h)
	}
	return cp, true
}

func refSVecEncodingScanContainer(raw []byte, isJSON bool) (StateEncodingMask, int) {
	var mask StateEncodingMask
	n := len(raw)
	nested := 0
	hasB64Candidate := false
	b64Start := -1
	b64Upper, b64Lower, b64Digit := false, false, false
	flushB64 := func(end int) {
		if b64Start < 0 {
			return
		}
		run := end - b64Start
		if run >= 16 && (run >= 24 || (b64Upper && b64Lower && b64Digit)) {
			hasPad := raw[end-1] == '=' || (end-2 >= b64Start && raw[end-2] == '=')
			if b64Upper && b64Lower && (b64Digit || hasPad || run >= 24) {
				hasB64Candidate = true
			}
		}
		b64Start = -1
		b64Upper, b64Lower, b64Digit = false, false, false
	}
	for i := 0; i < n; i++ {
		c := raw[i]
		if c == '%' && i+2 < n {
			h1 := unhex(raw[i+1])
			h2 := unhex(raw[i+2])
			if h1 >= 0 && h2 >= 0 {
				mask |= StateEncodingURL
				val := byte(h1<<4 | h2)
				if raw[i+1] == '2' && raw[i+2] == '5' {
					mask |= StateEncodingNestedURL
					level := 2
					j := i + 3
					for level < 4 && j+1 < n && raw[j] == '2' && raw[j+1] == '5' {
						level++
						j += 2
					}
					if level > nested {
						nested = level
					}
				}
				if val == 0xc0 || val == 0xc1 || val == 0xf5 || val == 0xff || val == 0xfe {
					mask |= StateEncodingOverlongUTF8
				}
				if raw[i+1] == 'u' || raw[i+1] == 'U' {
					mask |= StateEncodingOverlongUTF8
				}
				continue
			}
			if i+5 < n && (raw[i+1] == 'u' || raw[i+1] == 'U') {
				ok := true
				for j := i + 2; j < i+6; j++ {
					if unhex(raw[j]) < 0 {
						ok = false
						break
					}
				}
				if ok {
					mask |= StateEncodingOverlongUTF8 | StateEncodingURL
					i += 5
					continue
				}
			}
		}
		if c == '\\' && i+1 < n {
			switch raw[i+1] {
			case 'x', 'X':
				mask |= StateEncodingBackslashUnicode
			case 'u', 'U':
				cp, ok := refSVecBackslashUnicodeCP(raw, i+1)
				if !ok {
					mask |= StateEncodingBackslashUnicode
				} else if !isJSON || !(cp == 0x003c || cp == 0x003e || cp == 0x0026 || cp >= 0x0080) {
					mask |= StateEncodingBackslashUnicode
				}
			}
		}
		if c == '&' {
			j := i + 1
			if j < n && raw[j] == '#' {
				j++
				if j < n && (raw[j] == 'x' || raw[j] == 'X') {
					j++
				}
			}
			start := j
			for j < n && j-i <= 12 && ((raw[j] >= 'a' && raw[j] <= 'z') || (raw[j] >= 'A' && raw[j] <= 'Z') || (raw[j] >= '0' && raw[j] <= '9')) {
				j++
			}
			if j > start && j < n && raw[j] == ';' && j-i <= 12 {
				mask |= StateEncodingHTMLEntity
			}
		}
		if refSVecIsB64Byte(c) {
			if b64Start < 0 {
				b64Start = i
			}
			switch {
			case c >= 'A' && c <= 'Z':
				b64Upper = true
			case c >= 'a' && c <= 'z':
				b64Lower = true
			case c >= '0' && c <= '9':
				b64Digit = true
			}
		} else {
			flushB64(i)
		}
	}
	flushB64(n)
	if hasB64Candidate {
		mask |= StateEncodingBase64Param
	}
	layers := 0
	if mask&StateEncodingURL != 0 {
		layers = 1
	}
	if nested > layers {
		layers = nested
	}
	if mask&StateEncodingBackslashUnicode != 0 && layers == 0 {
		layers = 1
	}
	if mask&StateEncodingHTMLEntity != 0 && layers == 0 {
		layers = 1
	}
	if mask&StateEncodingOverlongUTF8 != 0 && layers == 0 {
		layers = 1
	}
	if mask&StateEncodingBase64Param != 0 && layers == 0 {
		layers = 1
	}
	if layers > 4 {
		layers = 4
	}
	return mask, layers
}

func refSVecEvasionFromMask(mask StateEncodingMask) float32 {
	score := float32(0)
	count := 0
	consider := func(bit StateEncodingMask, w float32) {
		if mask&bit != 0 {
			if w > score {
				score = w
			}
			count++
		}
	}
	consider(StateEncodingURL, .12)
	consider(StateEncodingNestedURL, .62)
	consider(StateEncodingHTMLEntity, .42)
	consider(StateEncodingBackslashUnicode, .48)
	consider(StateEncodingBase64Param, .52)
	consider(StateEncodingOverlongUTF8, .72)
	consider(StateEncodingGhostBits, .85)
	if count > 1 {
		score += float32(count-1) * .03
	}
	return refSVecClamp01(float64(score))
}

type refSVecMorph struct {
	purity         float32
	prose          float32
	lenLog         float32
	entropy        float32
	entropyJump    float32
	symbolDensity  float32
	quoteImbalance float32
	bracketDepth   float32
	decodeDepth    float32
	evasion        float32
	layers         uint8
	encoding       StateEncodingMask
	sketch         [4]float32
}

func refSVecFunctionalLayers(mask StateEncodingMask) int {
	layers := 0
	if mask&StateEncodingURL != 0 {
		layers = 1
	}
	if mask&StateEncodingNestedURL != 0 && layers < 2 {
		layers = 2
	}
	if mask&StateEncodingOverlongUTF8 != 0 && layers < 1 {
		layers = 1
	}
	if mask&StateEncodingBackslashUnicode != 0 && layers < 1 {
		layers = 1
	}
	if mask&StateEncodingHTMLEntity != 0 && layers < 1 {
		layers = 1
	}
	if mask&StateEncodingBase64Param != 0 && layers < 1 {
		layers = 1
	}
	if layers > 4 {
		layers = 4
	}
	return layers
}

func refSVecMix64(x uint64) uint64 {
	x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9
	x = (x ^ (x >> 27)) * 0x94d049bb133111eb
	return x ^ (x >> 31)
}

func refSVecHashUpdate(h uint64, b []byte) uint64 {
	for i := 0; i < len(b); i++ {
		h = (h ^ uint64(b[i])) * 0x100000001b3
	}
	return h
}

func refSVecProjectHashed(block []float32, h uint64, weight float32) {
	if weight == 0 || len(block) == 0 {
		return
	}
	h = refSVecMix64(h)
	idx := h & uint64(len(block)-1)
	if h>>63 != 0 {
		block[idx] -= weight
	} else {
		block[idx] += weight
	}
}

func refSVecProjectValue(block []float32, domain uint64, idx uint64, value float32) {
	if value == 0 {
		return
	}
	h := svecSketchSeed ^ domain ^ idx*0x9e3779b97f4a7c15
	refSVecProjectHashed(block, h, value)
}

func refSVecFocusNgramBuckets(raw []byte) [12]float32 {
	var ng [12]float32
	limit := min(len(raw), 512)
	for i := 0; i+4 <= limit; i++ {
		h := svecSketchSeed ^ svecDomainNgram
		h = refSVecHashUpdate(h, raw[i:i+4])
		h = refSVecMix64(h)
		idx := h % uint64(len(ng))
		if h>>63 != 0 {
			ng[idx]--
		} else {
			ng[idx]++
		}
	}
	return ng
}

func refSVecFocusSketch(raw []byte, m refSVecMorph) [4]float32 {
	var sketch [4]float32
	if len(raw) == 0 {
		return sketch
	}
	var rhythm [8]float32
	n := len(raw)
	caseFlips, tokenSwitches, repeats := 0, 0, 0
	var prev uint8
	prevClass := 0
	for i := 0; i < n; i++ {
		c := raw[i]
		class := 0
		switch {
		case c >= 'a' && c <= 'z':
			class = 1
		case c >= 'A' && c <= 'Z':
			class = 2
		case c >= '0' && c <= '9':
			class = 3
		case c == ' ' || c == '\t' || c == '\r' || c == '\n':
			class = 4
		default:
			class = 5
		}
		if i > 0 {
			if (raw[i-1] >= 'a' && raw[i-1] <= 'z' && c >= 'A' && c <= 'Z') ||
				(raw[i-1] >= 'A' && raw[i-1] <= 'Z' && c >= 'a' && c <= 'z') {
				caseFlips++
			}
			if class != prevClass {
				tokenSwitches++
			}
			if c == prev {
				repeats++
			}
		}
		prev = c
		prevClass = class
	}
	den := float32(max(1, n-1))
	rhythm[0] = refSVecClamp01(float64(caseFlips) / float64(den))
	rhythm[1] = refSVecClamp01(float64(tokenSwitches) / float64(den))
	rhythm[2] = refSVecClamp01(float64(repeats) / float64(den))
	rhythm[3] = m.symbolDensity
	rhythm[4] = m.quoteImbalance
	rhythm[5] = m.bracketDepth
	rhythm[6] = m.decodeDepth
	rhythm[7] = m.entropy
	for i := 0; i < len(rhythm); i++ {
		if rhythm[i] != 0 {
			refSVecProjectValue(sketch[:], svecDomainS3Sketch, uint64(i), rhythm[i])
		}
	}
	ng := refSVecFocusNgramBuckets(raw)
	for i := 0; i < len(ng); i++ {
		if ng[i] != 0 {
			refSVecProjectValue(sketch[:], svecDomainS3Sketch^0x4cf5ad432745937f, uint64(100+i), ng[i])
		}
	}
	return sketch
}

func refSVecComputeMorphContainer(raw []byte, isJSON bool) refSVecMorph {
	var m refSVecMorph
	n := len(raw)
	m.lenLog = refSVecClamp01(math.Log1p(float64(n)) / math.Log1p(4096))
	if n == 0 {
		return m
	}
	var freq [256]uint32
	letters, spaces, digits, symbols, quotes := 0, 0, 0, 0, 0
	qSingle, qDouble, qTick := 0, 0, 0
	decodedLen := 0
	for i := 0; i < len(raw); {
		ch := refSVecNextFocusChar(raw, i, isJSON)
		if ch.next <= i {
			ch.next = i + 1
		}
		i = ch.next
		decodedLen++
		if ch.nonASCII {
			letters++
			freq[0x80]++
			continue
		}
		if ch.literalQuote {
			freq['"']++
			quotes++
			symbols++
			continue
		}
		c := ch.b
		freq[c]++
		if ch.whitespace {
			spaces++
			continue
		}
		switch {
		case (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c >= 0x80:
			letters++
		case c >= '0' && c <= '9':
			digits++
		case c == ' ' || c == '\t' || c == '\r' || c == '\n':
			spaces++
		case c == '\'' || c == '"' || c == '`':
			quotes++
			symbols++
			switch c {
			case '\'':
				qSingle++
			case '"':
				qDouble++
			case '`':
				qTick++
			}
		default:
			symbols++
		}
	}
	if decodedLen <= 0 {
		decodedLen = 1
	}
	m.entropy = refSVecClamp01(refSVecShannonBits(&freq, decodedLen) / 8.0)
	m.purity = max(refSVecNumericPurity(raw), max(refSVecAlphaIdentPurity(raw), refSVecHashLike(raw)))
	m.prose = refSVecProseScore(decodedLen, letters, spaces, digits, symbols)
	m.entropyJump = refSVecEntropyJump(raw)
	m.symbolDensity = refSVecClamp01(float64(symbols) / float64(decodedLen))
	if quotes > 0 && (qSingle+qDouble+qTick) > 0 {
		m.quoteImbalance = refSVecQuoteImbalanceMetric(decodedLen, qSingle, qDouble, qTick)
	}
	m.bracketDepth = refSVecBracketScore(raw)
	m.encoding, _ = refSVecEncodingScanContainer(raw, isJSON)
	m.layers = uint8(refSVecFunctionalLayers(m.encoding))
	m.decodeDepth = refSVecClamp01(float64(m.layers) / 3.0)
	m.evasion = refSVecEvasionFromMask(m.encoding)
	m.sketch = refSVecFocusSketch(raw, m)
	return m
}

// ==================== 10k morphology bit-exact regression ====================

func svecMorphNextRand(state *uint64) uint64 {
	x := *state
	x ^= x << 13
	x ^= x >> 7
	x ^= x << 17
	*state = x
	return x
}

func svecMorphTemplateBytes(tpl []byte, n int) []byte {
	if n == 0 {
		return []byte{}
	}
	b := make([]byte, n)
	for i := range b {
		b[i] = tpl[i%len(tpl)]
	}
	return b
}

func svecMorphPatternBytes(pattern, n int, rng *uint64) []byte {
	if n == 0 {
		return []byte{}
	}
	switch pattern {
	case 0: // pure digits / floats
		if svecMorphNextRand(rng)&1 == 0 {
			return svecMorphTemplateBytes([]byte("1234567890"), n)
		}
		return svecMorphTemplateBytes([]byte("-123.4567890"), n)
	case 1: // identifiers
		b := svecMorphTemplateBytes([]byte("alpha_Beta-09.delta"), n)
		if !((b[0] >= 'a' && b[0] <= 'z') || (b[0] >= 'A' && b[0] <= 'Z') || b[0] == '_') {
			b[0] = 'a'
		}
		return b
	case 2: // hex 16..128B
		return svecMorphTemplateBytes([]byte("0123456789abcdefABCDEF"), n)
	case 3: // valid UUID (adapted for non-36 lengths)
		return svecMorphTemplateBytes([]byte("550e8400-e29b-41d4-a716-446655440000"), n)
	case 4: // 36B non-hex dashed string (adapted for non-36 lengths)
		return svecMorphTemplateBytes([]byte("xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"), n)
	case 5: // UTF-8 multibyte text
		return svecMorphTemplateBytes([]byte("你好世界é😀Ω≈ç√∫˜µ≤≥÷中文测试"), n)
	case 6: // percent escapes, nested encoding, %u and invalid %ZZ
		return svecMorphTemplateBytes([]byte("%2e%2525%u003c%ZZ%41%2F%25%252e"), n)
	case 7: // JSON escapes
		return svecMorphTemplateBytes([]byte(`\" \\ \n \u003c \u4e2d`), n)
	case 8: // HTML entities and unclosed entity
		return svecMorphTemplateBytes([]byte("&amp;&#60;&#x3c;&foo;&unknown"), n)
	case 9: // Base64 alphabet runs, with/without padding
		b := svecMorphTemplateBytes([]byte("QUJjMTIzNDU2Nzg5MGFiY2RlZmdoaUpLTE1OT1BRUlNUVVZXWFla"), n)
		if n >= 2 && svecMorphNextRand(rng)&1 == 0 {
			b[n-1] = '='
			if svecMorphNextRand(rng)&1 == 0 {
				b[n-2] = '='
			}
		}
		return b
	default: // raw pseudo-random bytes
		b := make([]byte, n)
		for i := range b {
			b[i] = byte(svecMorphNextRand(rng) >> 56)
		}
		return b
	}
}

func svecMorphTestCorpus() [][]byte {
	lengths := []int{0, 1, 2, 3, 4, 7, 8, 15, 16, 17, 23, 24, 25, 31, 32, 33, 36, 48, 63, 64, 65, 128, 255, 256, 511, 512, 513, 767, 768, 769, 1500}
	targeted := []string{
		"550e8400-e29b-41d4-a716-446655440000",
		"xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx",
		"%2e%2e%2f%2525%253c%u003c%u4e2d%ZZ%2",
		`{"text":"He said \"hello\" and \\ path\n\u003c\u4e2d"}`,
		"&amp;&#60;&#x3c;&foo",
		"QUJDREVGR0hJSktMTU5PUA==",
		"QUJDREVGR0hJSktMTU5PUA",
		"QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNkZWY=",
		"QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNkZWY",
		"QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNkZWZnaGlqa2xtbm9wcXJz",
		"你好世界🙂éΩ",
		"1234567890-12.340",
		"alpha_Beta-09.delta",
	}
	corpus := make([][]byte, 0, 10000)
	for _, s := range targeted {
		corpus = append(corpus, []byte(s))
	}
	rng := uint64(0x243f6a8885a308d3)
	const patterns = 11
	for _, n := range lengths {
		for p := 0; p < patterns; p++ {
			corpus = append(corpus, svecMorphPatternBytes(p, n, &rng))
		}
	}
	for len(corpus) < 10000 {
		n := lengths[int(svecMorphNextRand(&rng)%uint64(len(lengths)))]
		p := int(svecMorphNextRand(&rng) % patterns)
		corpus = append(corpus, svecMorphPatternBytes(p, n, &rng))
	}
	return corpus[:10000]
}

var svecMorphCompareNames = [...]string{
	"tokenQuality", "entropyJump", "purity", "prose", "lenLog", "entropy",
	"morph.entropyJump", "symbolDensity", "quoteImbalance", "bracketDepth",
	"decodeDepth", "evasion", "sketch[0]", "sketch[1]", "sketch[2]", "sketch[3]",
}

func TestSVecMorph10kBitExactReference(t *testing.T) {
	corpus := svecMorphTestCorpus()
	if len(corpus) != 10000 {
		t.Fatalf("corpus len=%d want 10000", len(corpus))
	}
	for idx, raw := range corpus {
		gotTQ, wantTQ := svecTokenQuality(raw), refSVecTokenQuality(raw)
		gotEJ, wantEJ := svecEntropyJump(raw), refSVecEntropyJump(raw)
		for _, isJSON := range []bool{false, true} {
			got := svecComputeMorphContainer(raw, isJSON)
			want := refSVecComputeMorphContainer(raw, isJSON)
			gotFloats := [...]float32{
				gotTQ, gotEJ, got.purity, got.prose, got.lenLog, got.entropy,
				got.entropyJump, got.symbolDensity, got.quoteImbalance, got.bracketDepth,
				got.decodeDepth, got.evasion, got.sketch[0], got.sketch[1], got.sketch[2], got.sketch[3],
			}
			wantFloats := [...]float32{
				wantTQ, wantEJ, want.purity, want.prose, want.lenLog, want.entropy,
				want.entropyJump, want.symbolDensity, want.quoteImbalance, want.bracketDepth,
				want.decodeDepth, want.evasion, want.sketch[0], want.sketch[1], want.sketch[2], want.sketch[3],
			}
			for f := range gotFloats {
				if math.Float32bits(gotFloats[f]) != math.Float32bits(wantFloats[f]) {
					t.Fatalf("case %d len=%d isJSON=%v field=%s: got=%g bits=%#08x want=%g bits=%#08x raw=%q",
						idx, len(raw), isJSON, svecMorphCompareNames[f],
						gotFloats[f], math.Float32bits(gotFloats[f]),
						wantFloats[f], math.Float32bits(wantFloats[f]), raw)
				}
			}
			if got.layers != want.layers {
				t.Fatalf("case %d len=%d isJSON=%v layers got=%d want=%d raw=%q", idx, len(raw), isJSON, got.layers, want.layers, raw)
			}
			if got.encoding != want.encoding {
				t.Fatalf("case %d len=%d isJSON=%v encoding got=%#x want=%#x raw=%q", idx, len(raw), isJSON, got.encoding, want.encoding, raw)
			}
		}
	}
}

func TestSVecWorkerCacheZeroGCPointers(t *testing.T) {
	var seen = map[reflect.Type]bool{}
	var check func(reflect.Type)
	check = func(rt reflect.Type) {
		if rt == nil || seen[rt] {
			return
		}
		seen[rt] = true
		switch rt.Kind() {
		case reflect.Pointer, reflect.Slice, reflect.Map, reflect.Chan, reflect.Func, reflect.Interface, reflect.String, reflect.UnsafePointer:
			t.Fatalf("svecWorkerCache contains pointer-bearing field type %s", rt)
		case reflect.Array:
			check(rt.Elem())
		case reflect.Struct:
			for i := 0; i < rt.NumField(); i++ {
				check(rt.Field(i).Type)
			}
		}
	}
	check(reflect.TypeOf(svecWorkerCache{}))
}
