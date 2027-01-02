//go:build secvec_accuracy_wip

package secvec_tests

import (
	sv "github.com/yaklang/secvec"
	"math"
	"strings"
	"testing"
)

func TestHTTPTransactionAssignmentFacts(t *testing.T) {
	multipart := func(k, v string) string {
		return "Content-Type: multipart/form-data; boundary=test-boundary\r\n\r\n--test-boundary\r\nContent-Disposition: form-data; name=\"" + k + "\"\r\n\r\n" + v + "\r\n--test-boundary--\r\n"
	}
	const form = "Content-Type: application/x-www-form-urlencoded\r\n\r\n"
	const json = "Content-Type: application/json\r\n\r\n"
	cases := []struct {
		path, rest        string
		login, proc, bulk bool
	}{
		{"?limit=1000", "", false, false, true},
		{"?rows=000000001000", "", false, false, true},
		{"?rows=0000000001000", "", false, false, false},
		{"?page_Size=01000&rows=10", "", false, false, true},
		{"?page_size=+1000", "", false, false, false},
		{"?rows=1000.0", "", false, false, false},
		{"?rows=0100&k=1000", "", false, false, false},
		{"?r%6fws=1000", "", false, false, false},
		{"?PASS=x&jsonrpc=v", "", true, true, false},
		{"", "Cookie: password=example; rows=1000; jsonrpc=v\r\n\r\n", false, false, false},
		{"", form + "rows=00042&jsonrpc=v&grant_type=x", true, true, false},
		{"", form + "rows=01234", false, false, true},
		{"", json + "{\"ROWS\":1000,\"pass\":\"book\",\"jsonrpc\":\"2\"}", true, true, true},
		{"", json + "{\"limit\":\"00001234\"}", false, false, true},
		{"", json + "{\"limit\":\"100\\u0030\"}", false, false, false},
		{"", json + "{\"li\\u006dit\":1000}", false, false, false},
		{"", json + "{\"rows\":10,\"next\":20000}", false, false, false},
		{"", multipart("Page_Size", "1000"), false, false, true},
		{"", multipart("ROWS", "0100"), false, false, false},
		{"", multipart("pass", "a"), true, false, false},
		{"", multipart("JsonRPC", "two"), false, true, false},
	}
	var w sv.FlowWorkspace
	for i, tc := range cases {
		method, body := "POST", tc.rest
		if body == "" {
			method, body = "GET", "\r\n"
		}
		msg := method + " /inbox" + tc.path + " HTTP/1.1\r\nHost: example.test\r\n" + body
		for _, observe := range []func([]byte, []byte, *sv.FlowWorkspace) (*sv.FlowDissection, []sv.HTTPParamVector, sv.HTTPFlowFacts){sv.DissectHTTPWithFacts, sv.DissectHTTPModelWithFacts} {
			input := []byte(msg)
			_, _, f := observe(input, nil, &w)
			saved := f.Capture()
			clear(input)
			observe([]byte("GET / HTTP/1.1\r\n\r\n"), nil, &w)
			var v sv.PVec2x
			if !saved.ProjectInto(&v) {
				t.Fatalf("case %d missing exchange", i)
			}
			for j, k := range []int{sv.Dim2xHTTPIsAuthLogin, sv.Dim2xHTTPIsWebhookRPC, sv.Dim2xHTTPIsBulkExport} {
				expected := []bool{tc.login, tc.proc, tc.bulk}[j]
				cutoff := []float32{.92, 1, .88}[j]
				if (v[k] >= cutoff) != expected || math.IsNaN(float64(v[k])) {
					t.Errorf("case %d D%d=%v, expected active=%v", i, k, v[k], expected)
				}
			}
		}
	}
}

func TestHTTPTransactionOverflowOwnership(t *testing.T) {
	// A competing overflow slot must never activate a discarded key.
	for _, count := range []int{0, 8, 16, 30, 32, 33, 36, 48, 60, 72, 160, 384} {
		req := "GET /inbox?" + strings.Repeat("tag=green&", count) + "limit=2000 HTTP/1.1\r\nHost: example.test\r\n\r\n"
		fd, _, f := sv.DissectHTTPWithFacts([]byte(req), nil, nil)
		kept := false
		for _, p := range fd.Params {
			if p.Name == "limit" {
				kept = true
			}
		}
		var v sv.PVec2x
		if !f.ProjectInto(&v) || (v[sv.Dim2xHTTPIsBulkExport] >= .88) != kept {
			t.Errorf("after %d fields retained=%v", count, kept)
		}
	}
}
