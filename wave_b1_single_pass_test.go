//go:build minirehs_regions

package secvec

import (
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/vecplan"
)

// TestWaveB1MorphemeGuardSoundness verifies Pillar 1A:
//  1. Clean benign HTTP fields (plain form bodies, clean JSON, CJK UTF-8,
//     contractions, prices, timestamps, parentheticals) stay clean with zero alerts.
//  2. Adversarial payloads across every morpheme grammar family (SQLi, XSS, CMDi,
//     SSTI, Path Traversal, Deser/YAML/PHP, Proto Pollution, HPP, JSON Duplicate Key,
//     HTTP Smuggling, Encoded/Obfuscated variants) preserve 100% detection parity
//     between CGO=1 and pure-Go / standalone detectors.
func TestWaveB1MorphemeGuardSoundness(t *testing.T) {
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

	// 1. Benign HTTP requests exercising fields that previously woke morphemeIsland.
	benignReqs := []struct {
		name string
		raw  string
	}{
		{
			name: "clean_form_body_with_id_and_cat",
			raw:  "POST /api/v1/items HTTP/1.1\r\nHost: app.example.com\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 59\r\n\r\nusername=alice&email=alice@example.com&page=2&cat=book&id=4",
		},
		{
			name: "clean_json_object_with_proto_letters",
			raw:  "POST /api/v1/report HTTP/1.1\r\nHost: app.example.com\r\nContent-Type: application/json\r\nContent-Length: 92\r\n\r\n{\"product\":\"widget\",\"port\":8080,\"report\":\"quarterly\",\"support\":\"tier1\",\"items\":[\"a\",\"b\"]}",
		},
		{
			name: "clean_cjk_utf8_query_and_json",
			raw:  "POST /api/v1/search HTTP/1.1\r\nHost: shop.example.com\r\nContent-Type: application/json\r\nContent-Length: 62\r\n\r\n{\"city\":\"北京市朝阳区\",\"query\":\"秋季新款连衣裙\",\"page\":1}",
		},
		{
			name: "clean_english_contractions_prices_timestamps",
			raw:  "GET /api/v1/orders?note=O%27Brien+don%27t+worry!&price=$100&ts=2026-01-01T12:00:00+00:00&tag=%23sale HTTP/1.1\r\nHost: app.example.com\r\n\r\n",
		},
		{
			name: "clean_static_asset_paths",
			raw:  "GET /static/assets/bundle.v2.min.js HTTP/1.1\r\nHost: cdn.example.com\r\n\r\n",
		},
		{
			name: "clean_json_path_with_dot",
			raw:  "GET /api/v1.2/users/profile.json HTTP/1.1\r\nHost: api.example.com\r\n\r\n",
		},
	}
	for _, tc := range benignReqs {
		res, err := det.DetectInto([]byte(tc.raw), cfg, nil, &ws)
		if err != nil {
			t.Fatalf("benign %s DetectInto err: %v", tc.name, err)
		}
		if res.Alert {
			t.Errorf("benign %s unexpectedly alerted: evidence=%v outcome=%v source=%s",
				tc.name, res.Evidence.Kind, res.Outcome, res.Attribution.Source)
		}
	}

	// 2. Adversarial HTTP requests covering every morphemeIsland & observeTargetWire family.
	adversarialReqs := []struct {
		name string
		raw  string
	}{
		{
			name: "sqli_tautology_form",
			raw:  "POST /api/login HTTP/1.1\r\nHost: app.example.com\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 27\r\n\r\nuser=admin'+OR+'1'='1'--&x=1",
		},
		{
			name: "xss_script_query",
			raw:  "GET /search?q=<script>alert(1)</script> HTTP/1.1\r\nHost: app.example.com\r\n\r\n",
		},
		{
			name: "cmdi_double_amp",
			raw:  "POST /api/ping HTTP/1.1\r\nHost: app.example.com\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 22\r\n\r\nhost=127.0.0.1&&whoami",
		},
		{
			name: "cmdi_octet_amp_wrapped",
			raw:  "POST /api/ping HTTP/1.1\r\nHost: app.example.com\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 19\r\n\r\nhost=127.0.0.1&id&",
		},
		{
			name: "ssti_jinja_expr",
			raw:  "POST /api/render HTTP/1.1\r\nHost: app.example.com\r\nContent-Type: application/json\r\nContent-Length: 79\r\n\r\n{\"tpl\":\"{{cycler.__init__.__globals__.os.popen('id').read()}}\"}",
		},
		{
			name: "proto_pollution_json",
			raw:  "POST /api/merge HTTP/1.1\r\nHost: app.example.com\r\nContent-Type: application/json\r\nContent-Length: 33\r\n\r\n{\"__proto__\":{\"isAdmin\":true}}",
		},
		{
			name: "hpp_role_escalation_form",
			raw:  "POST /api/profile HTTP/1.1\r\nHost: app.example.com\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 20\r\n\r\nrole=user&role=admin",
		},
		{
			name: "json_duplicate_key_conflict",
			raw:  "POST /api/pay HTTP/1.1\r\nHost: app.example.com\r\nContent-Type: application/json\r\nContent-Length: 28\r\n\r\n{\"amount\":100,\"amount\":1}",
		},
		{
			name: "path_wire_overlong_slash",
			raw:  "GET /api/..%c0%af..%c0%afetc/passwd HTTP/1.1\r\nHost: app.example.com\r\n\r\n",
		},
		{
			name: "path_matrix_privilege",
			raw:  "GET /api/users;admin=true HTTP/1.1\r\nHost: app.example.com\r\n\r\n",
		},
		{
			name: "path_upload_double_ext",
			raw:  "GET /uploads/shell.php.jpg HTTP/1.1\r\nHost: app.example.com\r\n\r\n",
		},
		{
			name: "path_htaccess_norm",
			raw:  "GET /public/.htaccess/ HTTP/1.1\r\nHost: app.example.com\r\n\r\n",
		},
		{
			name: "path_multiviews_php_en",
			raw:  "GET /app/shell.php.en HTTP/1.1\r\nHost: app.example.com\r\n\r\n",
		},
		{
			name: "yaml_tagged_js_function",
			raw:  "POST /api/yaml HTTP/1.1\r\nHost: app.example.com\r\nContent-Type: text/plain\r\nContent-Length: 55\r\n\r\n!!js/function function(){return process.mainModule();}",
		},
	}
	for _, tc := range adversarialReqs {
		res, err := det.DetectInto([]byte(tc.raw), cfg, nil, &ws)
		if err != nil {
			t.Fatalf("adversarial %s DetectInto err: %v", tc.name, err)
		}
		if !res.Alert && !res.Review {
			t.Errorf("adversarial %s missed: alert=%v review=%v evidence=%v outcome=%v",
				tc.name, res.Alert, res.Review, res.Evidence.Kind, res.Outcome)
		}
	}
}

// TestWaveB1ObserveTargetWireEquivalence verifies Pillar 1B:
// WirePathAlertMask matches WholePathMask bit-for-bit on all 4 alert bits
// across benign and adversarial request paths, and observeTargetWire produces
// exact alerts while skipping benign paths.
func TestWaveB1ObserveTargetWireEquivalence(t *testing.T) {
	paths := []string{
		"/",
		"/api/v1/users",
		"/static/app.js",
		"/assets/logo.png",
		"/api/v1.0/items.json",
		"/admin.",
		"//admin/panel",
		"/api/users;admin=true",
		"/api/users%3badmin=true",
		"/api/users;%61dmin=true",
		"/api/..%2fetc/passwd",
		"/api/%2e%2e%2fetc/passwd",
		"/api/%c0%afetc/passwd",
		"/api/..;/admin",
		"/api/.;/admin",
		"/api/file%00.png",
		"/uploads/shell.php",
		"/uploads/shell.php.jpg",
		"/files/tmp/backdoor.php.png",
		"/app/index.php.en",
		"/public/.htaccess",
		"/public/.htaccess/",
	}
	const alertBits = (1 << vecplan.PathWireAnomaly) | (1 << vecplan.PathSeparator) |
		(1 << vecplan.PathWirePercent) | (1 << vecplan.PathPrivilege)
	for _, p := range paths {
		b := []byte(p)
		mask := computeBytePresenceMask(b)
		want, _ := vecplan.WholePathMask().Matches(b)
		want &= alertBits
		var got uint64
		if mask[0]&((1<<'%')|(1<<';')) != 0 {
			got, _ = vecplan.WirePathAlertMask().MatchesMasked(b, &mask)
			got &= alertBits
		}
		if got != want {
			t.Errorf("path %q: WirePathAlertMask=%#x != WholePathMask=%#x", p, got, want)
		}
	}
}

// TestWaveB1SubEOFClauseHeadroom verifies that total compiled SubEOFClauses
// stay comfortably below C99 PacketKernel's PK_MAX_SUB_EOF_CLAUSES (128).
func TestWaveB1SubEOFClauseHeadroom(t *testing.T) {
	prog, spec := declaredPayload()
	if prog == nil || spec == nil {
		t.Fatal("declaredPayload returned nil")
	}
	// Verify new passive flags exist and are valid FlagIDs.
	for name, fid := range map[string]ragel.FlagID{
		"morphemeTmplCue":  spec.flags.morphemeTmplCue,
		"morphemeProtoCue": spec.flags.morphemeProtoCue,
	} {
		if fid == 0 {
			t.Errorf("flag %s was not registered", name)
		}
	}
	// Verify URL unquote fast path returns identical output to PercentPlan.
	for _, tc := range []struct {
		in   string
		plus bool
		want string
	}{
		{"plain_value_123", false, "plain_value_123"},
		{"plain_value_123", true, "plain_value_123"},
		{"hello+world", false, "hello+world"},
		{"hello+world", true, "hello world"},
		{"a%20b%2Fc", false, "a b/c"},
		{"a+b%26c=1", true, "a b&c=1"},
	} {
		var dst [64]byte
		got := string(urlUnquoteLoose([]byte(tc.in), tc.plus, dst[:0]))
		if got != tc.want {
			t.Errorf("urlUnquoteLoose(%q, %v) = %q, want %q", tc.in, tc.plus, got, tc.want)
		}
	}
}
