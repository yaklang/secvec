//go:build minirehs_regions

package secvec

import (
	"encoding/base64"
	"fmt"
	"math"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

// TestWaveB2AppendFastColdDirtyReuse verifies that httpFieldMeta.coldDirty
// resets all cold fields whenever a slot was previously mutated (via admitKey,
// binding, keepIsland, captureLive, decoded emitFastZeroRisk, or LIVE
// emitHTTPRegionField), while leaving clean fast-path reuse completely free of
// stale cold-field leakage.
func TestWaveB2AppendFastColdDirtyReuse(t *testing.T) {
	var v httpParamViews

	// Allocate 4 slots and dirty different subsets of cold fields on each.
	m0 := v.appendFast(12, 0, false, false, 0)
	m0.admitKey("redirect_url")
	m0.binding("redirect_url")
	if !m0.coldDirty || m0.keyFacts.binding == 0 || m0.nameBinding == 0 {
		t.Fatalf("slot 0 expected coldDirty and non-zero keyFacts/nameBinding")
	}

	m1 := v.appendFast(24, httpJSON, false, false, 0)
	m1.keepIsland(islandDecision{family: ClassSQLi, start: 2, end: 18, decoded: true, contextual: true})
	m1.benignSerialized = true
	m1.benignUnsignedJWT = true
	m1.reqHeaderID = 7
	if !m1.coldDirty || m1.island.end != 18 {
		t.Fatalf("slot 1 expected coldDirty and island")
	}

	m2 := v.appendFast(32, httpForm, false, false, 0)
	m2.capture(ragel.ViewRelation{
		Active:       true,
		PercentSigns: 4,
		URLBytes:     6,
		Depth:        2,
		Residual:     true,
		Shared:       1,
		Union:        3,
		Raw:          ragel.LayoutCounts{Width: 10, Digits: 10},
		Decoded:      ragel.LayoutCounts{Width: 8, Letters: 8},
	})
	if !m2.coldDirty || m2.layers != 2 || !m2.residual || !m2.unstable || m2.invalidEscapes == 0 || m2.agreement == 0 {
		t.Fatalf("slot 2 expected coldDirty and capture fields set")
	}

	// Slot 3 remains completely clean (!coldDirty).
	m3 := v.appendFast(8, 0, true, false, 0)
	if m3.coldDirty {
		t.Fatalf("slot 3 expected clean !coldDirty")
	}

	// Simulate next request: shrink slice without wholesale clear.
	v.fields = v.fields[:0]

	for i := 0; i < 4; i++ {
		m := v.appendFast(5+i, 0, i == 3, false, 0)
		if m.coldDirty {
			t.Errorf("reused slot %d still has coldDirty=true", i)
		}
		if m.overflow || m.broken || m.conflict || m.noTrack || m.unfolded ||
			m.benignSerialized || m.benignUnsignedJWT ||
			m.invalidEscapes != 0 || m.layers != 0 || m.residual || m.unstable || m.agreement != 0 ||
			m.reqHeaderID != 0 || m.keyFacts != (httpKeyFacts{}) ||
			m.nameBinding != 0 || m.nameUses != 0 || m.island != (fieldIsland{}) {
			t.Errorf("reused slot %d leaked cold field state: %+v", i, *m)
		}
		if m.rawWidth != 5+i || m.container != 0 || m.identifier != (i == 3) {
			t.Errorf("reused slot %d hot fields mismatch: rawWidth=%d container=%d ident=%v",
				i, m.rawWidth, m.container, m.identifier)
		}
	}

	// Also exercise real Detector reuse across LIVE attack -> decoded -> benign requests
	// on the same HTTPRegionWorkspace to prove zero cross-request cold leakage.
	det, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatalf("DefaultHTTPDetector: %v", err)
	}
	cfg, err := DefaultHTTPMultiConfig()
	if err != nil {
		t.Fatalf("DefaultHTTPMultiConfig: %v", err)
	}
	var ws, fresh HTTPRegionWorkspace
	defer ws.Close()
	defer fresh.Close()

	dirtyReq := []byte("POST /api/search?q=1%27%20UNION%20SELECT%201,2,3--&redirect=https://evil.example/x HTTP/1.1\r\n" +
		"Host: app.example.com\r\n" +
		"Content-Type: application/json\r\n" +
		"Content-Length: 47\r\n\r\n" +
		`{"cmd":"$(whoami)","note":"%3Cscript%3E1%3C/"}` + "\n")
	benignReq := []byte("GET /api/items?page=2&limit=20&sort=asc&tag=books HTTP/1.1\r\n" +
		"Host: app.example.com\r\n" +
		"User-Agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)\r\n" +
		"Accept: application/json\r\n\r\n")

	if _, err := det.DetectInto(dirtyReq, cfg, nil, &ws); err != nil {
		t.Fatalf("dirty DetectInto: %v", err)
	}
	gotReused, err := det.DetectInto(benignReq, cfg, nil, &ws)
	if err != nil {
		t.Fatalf("reused benign DetectInto: %v", err)
	}
	gotFresh, err := det.DetectInto(benignReq, cfg, nil, &fresh)
	if err != nil {
		t.Fatalf("fresh benign DetectInto: %v", err)
	}
	if gotReused.Alert != gotFresh.Alert || gotReused.Outcome != gotFresh.Outcome || gotReused.Resolution != gotFresh.Resolution ||
		ws.global != fresh.global || len(gotReused.Regions.Fields) != len(gotFresh.Regions.Fields) {
		t.Fatalf("reused workspace diverged from fresh workspace:\nreused: alert=%v outcome=%v fields=%d\nfresh:  alert=%v outcome=%v fields=%d",
			gotReused.Alert, gotReused.Outcome, len(gotReused.Regions.Fields),
			gotFresh.Alert, gotFresh.Outcome, len(gotFresh.Regions.Fields))
	}
	for i := range gotReused.Regions.Fields {
		if gotReused.Regions.Fields[i].Vector != gotFresh.Regions.Fields[i].Vector {
			t.Fatalf("reused field[%d] vector diverged from fresh workspace", i)
		}
	}
}

// TestWaveB2WinMaxBitExact verifies integer uint8 winMax accumulation is
// bit-for-bit identical to float32 windowFeatures accumulation across
// observeZeroRiskAt, observeScalarAt, observe, recordSparseZeroValue, and project.
func TestWaveB2WinMaxBitExact(t *testing.T) {
	windows := []ragel.SyntaxWindow{
		{End: 0, Quotes: 63, Brackets: 63}, // End == 0 must be ignored
		{End: 12, Quotes: 1, Brackets: 5, Escapes: 0, Operators: 17, Separators: 3, Spaces: 8, Controls: 0, Punctuation: 2},
		{End: 64, Quotes: 7, Brackets: 2, Escapes: 11, Operators: 4, Separators: 19, Spaces: 6, Controls: 1, Punctuation: 31},
		{End: 40, Quotes: 3, Brackets: 12, Escapes: 11, Operators: 22, Separators: 0, Spaces: 48, Controls: 2, Punctuation: 15},
	}

	var ref [8]float32
	var facts HTTPGlobalFacts
	var dummy PVec2x
	for i, w := range windows {
		if w.End != 0 {
			for j, x := range windowFeatures(w) {
				if x > ref[j] {
					ref[j] = x
				}
			}
		}
		switch i % 3 {
		case 0:
			facts.shape.observeScalarAt(&facts.winMax, &dummy, w, nil)
		case 1:
			facts.shape.observeZeroRiskAt(&facts.evidence, &facts.hits, &facts.winMax, &dummy, 1, 0, w, nil)
		case 2:
			facts.shape.observe(&facts.evidence, &facts.hits, &facts.winMax, &dummy, LocQuery, 0, 0, w, nil)
		}
	}

	var got HTTPGlobalVector
	facts.project(&got)
	for j := 0; j < 8; j++ {
		if math.Float32bits(got[40+j]) != math.Float32bits(ref[j]) {
			t.Fatalf("winMax[%d] bit mismatch: got %g (0x%x), want %g (0x%x)",
				j, got[40+j], math.Float32bits(got[40+j]), ref[j], math.Float32bits(ref[j]))
		}
	}

	// Verify sparse-skipped header window merge via zeroSigWinMax.
	var ws HTTPRegionWorkspace
	ws.collectGlobal = true
	ws.collectWindows = true
	var refSparse [8]float32
	for _, w := range windows {
		ws.recordSparseZeroValue(LocHeader, 16, 1, 1, nil, w)
		if w.End != 0 {
			for j, x := range windowFeatures(w) {
				if x > refSparse[j] {
					refSparse[j] = x
				}
			}
		}
	}
	var ctx httpGlobalContext
	ctx.fields = 2
	ctx.totals.counts[4] = 1
	ctx.sparseActive = true
	ctx.collectWindows = true
	ctx.activeCookieValues = 1
	ctx.zeroSignalValues = 1
	ctx.zeroSigWinMax = ws.zeroSigWinMax
	var gSparse HTTPGlobalVector
	ctx.project(&gSparse)
	for j := 0; j < 8; j++ {
		if math.Float32bits(gSparse[40+j]) != math.Float32bits(refSparse[j]) {
			t.Fatalf("zeroSigWinMax[%d] bit mismatch: got %g, want %g", j, gSparse[40+j], refSparse[j])
		}
	}
}

// TestWaveB2OfferTopEquivalence verifies offerTop fast-reject produces 100%
// identical kept slots, final order, Discarded count, and MaxDeselected peak
// compared to calling ragel.RegionTopK.Offer directly.
func TestWaveB2OfferTopEquivalence(t *testing.T) {
	selections := []ragel.RegionSelection{
		{MinK: 0, MaxK: 8, ExpandAt: 0.15},
		{MinK: 2, MaxK: 8, ExpandAt: 0.15},
		{MinK: 2, MaxK: 4, ExpandAt: 0.04},
	}
	scores := []float32{0.01, 0.02, 0.005, 0.01, 0.03, 0.0, 0.1499, 0.15, 0.5, 0.02, 0.8, 0.001, 0.15, 0.25}

	for _, sel := range selections {
		var ws HTTPRegionWorkspace
		var ref ragel.RegionTopK
		if err := ws.top.Reset(sel); err != nil {
			t.Fatal(err)
		}
		if err := ref.Reset(sel); err != nil {
			t.Fatal(err)
		}
		ws.selection = sel
		ws.keptValues = 0
		ws.worstValueScore = float32(math.Inf(1))
		ws.fastDiscarded = 0
		ws.fastDiscardedPeak = 0

		for i, sc := range scores {
			s1, k1 := ws.offerTop(i, sc)
			if k1 {
				ws.keptValues++
				if sc < ws.worstValueScore {
					ws.worstValueScore = sc
				}
			}
			s2, k2 := ref.Offer(i, sc)
			if s1 != s2 || k1 != k2 {
				t.Fatalf("sel=%+v idx=%d score=%g: offerTop=(%d,%v) != ref=(%d,%v)", sel, i, sc, s1, k1, s2, k2)
			}
		}
		r1 := ws.top.Finish()
		r2 := ref.Finish()
		if len(r1) != len(r2) {
			t.Fatalf("sel=%+v finish len %d != %d", sel, len(r1), len(r2))
		}
		for i := range r1 {
			if r1[i] != r2[i] {
				t.Fatalf("sel=%+v rank[%d] %+v != %+v", sel, i, r1[i], r2[i])
			}
		}
		d1, h1 := ws.top.Discarded()
		d1 += ws.fastDiscarded
		if ws.fastDiscardedPeak > h1 {
			h1 = ws.fastDiscardedPeak
		}
		d2, h2 := ref.Discarded()
		if d1 != d2 || math.Float32bits(h1) != math.Float32bits(h2) {
			t.Fatalf("sel=%+v discarded=(%d,%g) != ref=(%d,%g)", sel, d1, h1, d2, h2)
		}
	}
}

// TestWaveB2Base64AndArchiveGuardSoundness verifies that the tightened
// scalarBase64Prove SubEOFGuard, evalScalarBase64Prove fast paths, and
// BinaryLayoutReader / TAR / ZIP archive guards preserve 100% detection on
// adversarial payloads while keeping benign JWT / binary-B64 / long-text clean.
func TestWaveB2Base64AndArchiveGuardSoundness(t *testing.T) {
	det, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatalf("DefaultHTTPDetector: %v", err)
	}
	cfg, err := DefaultHTTPMultiConfig()
	if err != nil {
		t.Fatalf("DefaultHTTPMultiConfig: %v", err)
	}
	var ws HTTPRegionWorkspace
	defer ws.Close()

	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

	// 1. Adversarial Base64-encoded payloads across XSS, SQLi, CMDi, SSTI, Deser, Double-B64, Hex-Cmd.
	advB64 := []struct {
		name    string
		payload string
	}{
		{"b64_xss_script", b64("<script>alert(1)</script>")},
		{"b64_sqli_union", b64("1' UNION SELECT username,password FROM users--")},
		{"b64_cmdi_subshell", b64("$(whoami); cat /etc/passwd")},
		{"b64_ssti_jinja", b64("{{7*7}}{{config.__class__.__mro__}}")},
		{"b64_php_webshell", b64("<?php system($_GET['c']); ?>")},
		{"b64_double_encoded_xss", b64(b64("<script>alert(1)</script>"))},
		{"b64_json_inner_xss", b64(`{"data":"<script>alert(1)</script>"}`)},
		{"b64_pct_xss", b64("%3Cscript%3Ealert(1)%3C/script%3E")},
		{"b64_deser_php", b64(`O:8:"stdClass":1:{s:3:"cmd";s:6:"whoami";}`)},
	}
	for _, tc := range advB64 {
		req := fmt.Sprintf("GET /api/load?tok=%s HTTP/1.1\r\nHost: app.example.com\r\n\r\n", tc.payload)
		res, err := det.DetectInto([]byte(req), cfg, nil, &ws)
		if err != nil {
			t.Fatalf("%s DetectInto err: %v", tc.name, err)
		}
		if !res.Alert {
			t.Errorf("%s failed to alert (evidence=%v outcome=%v source=%s)", tc.name, res.Evidence.Kind, res.Outcome, res.Attribution.Source)
		}
	}

	// 2. Adversarial POSIX ustar symlink TAR header (>263 bytes) must still alert!
	tarBuf := make([]byte, 512)
	copy(tarBuf[0:], "evil.php")
	tarBuf[156] = '2' // symlink
	copy(tarBuf[157:], "/etc/passwd")
	copy(tarBuf[257:], "ustar")
	if !isTarUstarHeader(tarBuf) {
		t.Fatalf("isTarUstarHeader returned false on valid ustar symlink header")
	}
	tarReq := fmt.Sprintf("POST /upload HTTP/1.1\r\nHost: app.example.com\r\nContent-Type: application/octet-stream\r\nContent-Length: %d\r\n\r\n%s",
		len(tarBuf), string(tarBuf))
	if res, err := det.DetectInto([]byte(tarReq), cfg, nil, &ws); err != nil {
		t.Fatalf("tar DetectInto err: %v", err)
	} else if !res.Alert {
		t.Errorf("adversarial ustar symlink TAR failed to alert")
	}

	// 3. Benign >=300B body containing letters u,s,t,a,r and digits 1,2 (no ustar header)
	// and benign signed JWT / opaque binary Base64 tokens must stay clean.
	longBenign := strings.Repeat("custom status report item 12 summary update ", 10)
	if isTarUstarHeader([]byte(longBenign)) {
		t.Fatalf("isTarUstarHeader matched benign prose")
	}
	jwtHdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`))
	jwtPay := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"user42","iat":1700000000,"exp":1700003600}`))
	jwtSig := base64.RawURLEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
	benignReqs := []struct {
		name string
		raw  string
	}{
		{
			name: "benign_jwt_bearer",
			raw:  fmt.Sprintf("GET /api/me HTTP/1.1\r\nHost: app.example.com\r\nAuthorization: Bearer %s.%s.%s\r\n\r\n", jwtHdr, jwtPay, jwtSig),
		},
		{
			name: "benign_long_body_with_ustar_letters",
			raw:  fmt.Sprintf("POST /api/notes HTTP/1.1\r\nHost: app.example.com\r\nContent-Type: text/plain\r\nContent-Length: %d\r\n\r\n%s", len(longBenign), longBenign),
		},
		{
			name: "benign_random_binary_b64_cookie",
			raw:  "GET /api/home HTTP/1.1\r\nHost: app.example.com\r\nCookie: sid=" + b64("\x01\x9f\x10\xe3\x05\xab\x77\x12\xfe\x88\x34\x19\xc0\x02\x45\xdd\x11\x8a") + "\r\n\r\n",
		},
		{
			name: "benign_pct20_url_no_crlf",
			raw:  "GET /api/search?q=hello%20world%20status%202026 HTTP/1.1\r\nHost: app.example.com\r\n\r\n",
		},
	}
	for _, tc := range benignReqs {
		res, err := det.DetectInto([]byte(tc.raw), cfg, nil, &ws)
		if err != nil {
			t.Fatalf("%s DetectInto err: %v", tc.name, err)
		}
		if res.Alert {
			t.Errorf("%s unexpectedly alerted (evidence=%v outcome=%v source=%s)",
				tc.name, res.Evidence.Kind, res.Outcome, res.Attribution.Source)
		}
	}
}
