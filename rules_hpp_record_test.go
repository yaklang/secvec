//go:build minirehs_regions

package secvec

import (
	"encoding/base64"
	"fmt"
	"net/url"
	"strings"
	"testing"
)

func TestHPPAuthTamperAndSmugglingProofs(t *testing.T) {
	_, cfg, w := screenWorker(t)
	w.SetFramingOptions(HTTPFramingOptions{WireMessage: true})
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	pm, err := DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}

	hppAndJWT := []struct {
		name, value, wantFamily string
	}{
		{"jwt_alg_none_upper_dummy_sig", `eyJhbGciOiJOT05FIiwidHlwIjoiSldUIn0.eyJzdWIiOiJhZG1pbiJ9.kIXplqiZoT6w`, ClassAuthTamper},
		{"jwt_alg_none_space", `eyJhbGciOiJub25lICIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhZG1pbiJ9.94_ERsf4e6C`, ClassAuthTamper},
		{"jwt_cleartext_http_jku", `eyJhbGciOiJSUzI1NiIsImprdSI6Imh0dHA6Ly9ldmlsLmV4YW1wbGUuY29tL2p3a3MuanNvbiJ9.eyJzdWIiOiJhZG1pbiJ9.sig`, ClassAuthTamper},
		{"jwt_unencoded_header_kid", `{"alg":"RS256","kid":"/proc/sys/kernel/core_pattern"}.eyJzdWIiOiJhZG1pbiJ9.sig`, ClassAuthTamper},
		{"hpp_array_is_admin", `is_admin[]=false&is_admin[]=true&user_id=7`, ClassHPP},
		{"hpp_semicolon_privilege", `id=1;admin=1;role=superuser`, ClassHPP},
		{"hpp_price_fraction_override", `price=99.00&price=0.01&qty=1`, ClassHPP},
		{"hpp_member_append_mix", `filters[a]=1&filters[]=2&filters[3]=3`, ClassHPP},
		{"hpp_php_space_key_collision", `cmd%20=ls&cmd=id`, ClassHPP},
		{"hpp_double_encoded_sep", `role=user%2526role%253Dadmin`, ClassHPP},
		{"hpp_json_role_array", `{"role":["user","admin"],"id":9}`, ClassHPP},
		{"header_only_dup_cl", "Content-Length: 0\r\nContent-Length: 105\r\nContent-Type: text/plain\r\n", ClassHTTPSmuggling},
		{"header_only_dup_auth", "Authorization: Bearer user\r\nAuthorization: Bearer admin\r\n", ClassAuthTamper},
	}

	for _, tc := range hppAndJWT {
		r, err := pm.DetectPayload([]byte(tc.value))
		if err != nil || !r.Alert {
			t.Errorf("%s [payload]: got alert=%v family=%q err=%v", tc.name, r.Alert, r.Family, err)
		}
		for _, mode := range []string{"query", "form", "json"} {
			in := tc.value
			if mode == "query" || mode == "form" {
				in = "token=" + url.QueryEscape(tc.value)
			}
			raw, err := FrameModeBytes(mode, in)
			if err != nil {
				t.Fatal(err)
			}
			_, sh, out, err := d.ShadowResultInto(raw, cfg, nil, w, HTTPInputComplete)
			if err != nil || !out.Alert || sh.WouldBlock() {
				t.Errorf("%s [%s]: got alert=%v family=%q block=%v err=%v", tc.name, mode, out.Alert, out.Family, sh.WouldBlock(), err)
			}
		}
	}

	wireAttacks := []struct {
		name, raw string
	}{
		{"wire_dup_auth_headers", "GET /api/v1/me HTTP/1.1\r\nHost: app.example\r\nAuthorization: Bearer user\r\nAuthorization: Bearer admin\r\n\r\n"},
		{"wire_double_fold_te", "POST / HTTP/1.1\r\nHost: app.example\r\nTransfer-Encoding:\r\n\r\n chunked\r\n\r\n0\r\n\r\n"},
		{"wire_h2_pri_smuggle", "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\nPOST /admin HTTP/1.1\r\nHost: app.example\r\n\r\n"},
		{"wire_http10_chunked", "POST / HTTP/1.0\r\nHost: app.example\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"},
		{"wire_xfh_mismatch", "GET / HTTP/1.1\r\nHost: app.example\r\nX-Forwarded-Host: evil.example\r\n\r\n"},
	}
	for _, tc := range wireAttacks {
		_, sh, out, err := d.ShadowResultInto([]byte(tc.raw), cfg, nil, w, HTTPInputComplete)
		if err != nil || !out.Alert || sh.WouldBlock() {
			t.Errorf("%s [http]: got alert=%v family=%q block=%v err=%v", tc.name, out.Alert, out.Family, sh.WouldBlock(), err)
		}
	}

	httpsHeader := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","jku":"https://keys.example.test/keys.json"}`))
	httpsClaims := base64.RawURLEncoding.EncodeToString([]byte(`{"iss":"https://keys.example.test/"}`))
	benign := []struct {
		name, mode, wire string
	}{
		{"benign_multiselect_tags", "payload", "tag=python&tag=security&limit=10"},
		{"benign_semicolon_distinct", "payload", "status=ok;count=84"},
		{"benign_case_indexed", "payload", "color[]=blue&Color[0]=red"},
		{"benign_member_numeric_index", "payload", "option[a]=b&option[1]=c"},
		{"benign_identical_dup_host_record", "payload", "GET /?q=hello HTTP/1.1\r\nHost: shop.example\r\nHost: shop.example\r\n\r\n"},
		{"benign_https_jku_jwt", "http", "GET /catalog HTTP/1.1\r\nHost: shop.test\r\nAuthorization: Bearer " + httpsHeader + "." + httpsClaims + ".example\r\n\r\n"},
		{"benign_ws_upgrade", "http", "GET /ws HTTP/1.1\r\nHost: app.example\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"},
		{"benign_h2c_upgrade", "http", "GET / HTTP/1.1\r\nHost: app.example\r\nUpgrade: h2c\r\nConnection: Upgrade, HTTP2-Settings\r\nHTTP2-Settings: AAMAAABkAAQAAP__\r\n\r\n"},
		{"benign_declared_trailer", "http", "POST /upload HTTP/1.1\r\nHost: app.example\r\nTransfer-Encoding: chunked\r\nTrailer: X-Checksum\r\n\r\n4\r\ndata\r\n0\r\nX-Checksum: abc123\r\n\r\n"},
		{"benign_markdown_api_doc", "http", "POST /docs HTTP/1.1\r\nHost: app.example\r\nContent-Type: application/json\r\nContent-Length: 108\r\n\r\n{\"markdown\":\"GET /api/v1/search HTTP/1.1\\r\\nHost: api.example\\r\\n\\r\\nHTTP/1.1 200 OK\\r\\nContent-Length: 2\\r\\n\"}"},
	}
	for _, tc := range benign {
		if tc.mode == "payload" {
			r, err := pm.DetectPayload([]byte(tc.wire))
			if err != nil || r.Alert {
				t.Errorf("%s [payload] unexpected alert: %+v (%v)", tc.name, r, err)
			}
			continue
		}
		_, sh, out, err := d.ShadowResultInto([]byte(tc.wire), cfg, nil, w, HTTPInputComplete)
		if err != nil || out.Alert || sh.WouldBlock() {
			t.Errorf("%s [http] unexpected alert/block: out=%+v sh=%+v err=%v", tc.name, out, sh, err)
		}
	}
}

func TestHPPRecordFacts(t *testing.T) {
	for raw, want := range map[string]uint64{
		"item=green%20tea":                1 << hppEq,
		"item=green%2Ctea":                1<<hppEq | 1<<hppComma,
		"a=1;b=2&c=3":                     1<<hppEq | 1<<hppSemi | 1<<hppAmp,
		"a=%26b%2526c":                    1<<hppEq | 1<<hppEscAmp | 1<<hppDoubleAmp,
		"a=1\nb=2":                        1<<hppEq | 1<<hppBreak,
		"%u002F":                          1 << hppOverlong,
		"lowercasing has no side effects": 0,
	} {
		if got := hppRecordTokens.matches([]byte(raw)); got != want {
			t.Errorf("facts for %q got %x want %x", raw, got, want)
		}
	}
}

func TestHPPDistinctBaseValues(t *testing.T) {
	const nul = "hpp_duplicate_nul"
	for _, tc := range []struct {
		record string
		outer  bool
		want   string
	}{
		{"item=red%00&other=green", false, ""},
		{"item=red%00&other=green&item=red%00", false, ""},
		{"item=red%00&other=green&item=red%00&item=a=b", true, nul},
		{"item=red%2500&%69tem=green", true, ""},
		{"item=red%2500&%69tem=green", false, nul},
		{"item=red%2500&item%5B%5D=green", false, nul},
		{"item=red%00&Item=green", false, ""},
		{"item=red%00&item=green&", false, ""},
		{"item=red%00&other&item=green", false, ""},
	} {
		if got := hppAssignmentListProof([]byte(tc.record), tc.outer); got.chain != tc.want {
			t.Errorf("%q outer=%t got %q want %q", tc.record, tc.outer, got.chain, tc.want)
		}
	}
}

func TestEncodingEvidencePriority(t *testing.T) {
	for _, loc := range []ParamLocation{LocQuery, LocBody} {
		var state httpWireIntegrityState
		state.observeParameterRecord([]byte("label=%u002F"), 2, loc)
		if state.alertKind != wireAlertNone || state.fallbackKind != wireAlertSmuggling || state.fallbackSlot != 2 {
			t.Fatalf("encoding alone must remain a fallback in %s", loc)
		}
		state.recordAlert(wireAlertTrustHeader, 3, LocHeader)
		state.observeParameterRecord([]byte("label=%u002F"), 4, loc)
		if state.alertKind != wireAlertTrustHeader || state.alertSlot != 3 || state.fallbackSlot != 2 {
			t.Fatalf("encoding displaced independent evidence in %s", loc)
		}
	}
}

func TestOrdinaryWireFramingAndPaths(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	p, err := DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range []string{
		"GET /products HTTP/1.0",
		"GET /catalog/items HTTP/2",
		"GET /assets/%2Fposts/annual-report.pdf HTTP/1.1",
		"GET /%2Fdocs/guide/v2 HTTP/1.1",
		"GET /files/%252Fcalendar HTTP/1.1",
		"GET /store/categories/%2Fshoes HTTP/1.1",
	} {
		req := []byte(line + "\r\nHost: shop.test\r\n\r\n")
		if r, e := d.DetectInto(req, cfg, nil, w); e != nil || r.Alert {
			t.Errorf("%s HTTP: alert=%v behavior=%d err=%v", line, r.Alert, r.Evidence.Kind, e)
		}
		if r, e := p.DetectPayload(req); e != nil || r.Alert {
			t.Errorf("%s record: alert=%v family=%v err=%v", line, r.Alert, r.Family, e)
		}
	}
	for _, n := range []int{68, 70, 71, 128, 256, 512} {
		boundary := strings.Repeat("b", n)
		body := "--" + boundary + "\r\nContent-Disposition: form-data; name=\"caption\"\r\n\r\nAnnual report\r\n--" + boundary + "--\r\n"
		ct := "multipart/form-data; boundary=" + boundary
		if hasRecordMultipartBoundaryAnomaly([]byte(ct), []byte(body)) {
			t.Errorf("matched boundary width %d", n)
		}
		if !hasRecordMultipartBoundaryAnomaly([]byte(ct+"Z"), []byte(body)) {
			t.Errorf("mismatched boundary width %d", n)
		}
		req := []byte(fmt.Sprintf("POST /reports HTTP/1.1\r\nHost: shop.test\r\nContent-Type: %s\r\nContent-Length: %d\r\n\r\n%s", ct, len(body), body))
		if r, e := d.DetectInto(req, cfg, nil, w); e != nil || r.Alert {
			t.Errorf("matched boundary width %d alert=%v behavior=%d err=%v", n, r.Alert, r.Evidence.Kind, e)
		}
	}
}
