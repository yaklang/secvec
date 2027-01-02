//go:build minirehs_regions && secvec_accuracy_wip

package secvec_tests

import (
	"bytes"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
)

func TestHTTPInspectProxy(t *testing.T) {
	m, cfg := multiDefaults(t)
	var w secvec.HTTPRegionWorkspace
	defer w.Close()
	const header = "POST /reports HTTP/1.1\r\nHost: collector.example.org\r\nContent-Type: application/json; charset=utf-8\r\n\r\n"
	const entry = `{"http_response_code":200,"network_changed":false,"protocol":"HTTP","request_age_ms":840,"request_elapsed_ms":204,"sample_rate":0.1,"server_ip":"127.0.0.1:8080","status":"ok","url":"https://shop.example.org/","was_proxied":true}`
	const report = `{"entries":[` + entry + `],"reporter":"chrome"}`
	for _, body := range []string{report, `{"entries":[` + entry + "," + entry + `],"reporter":"chrome"}`} {
		out, e := m.InspectInto([]byte(header+body), cfg, nil, &w)
		if e != nil || !out.Prediction.IsAttack || out.Alert || !out.Review || out.Signals != secvec.HTTPProxyReport {
			t.Fatalf("expected review, model=%v alert=%v flags=%d err=%v", out.Prediction, out.Alert, out.Signals, e)
		}
	}
	for _, body := range []string{
		`{"server_ip":"127.0.0.1:8080"}`,
		strings.Replace(report, `"was_proxied":true`, `"was_proxied":false`, 1),
		strings.Replace(report, `"server_ip":`, `"server_ip":"127.0.0.1:8080","server_ip":`, 1),
		strings.Replace(report, `"request_age_ms":840,`, "", 1),
		strings.Replace(report, `"reporter":`, `"other":"extra","reporter":`, 1),
		strings.Replace(report, "https://shop.example.org/", "https://127.0.0.1/", 1),
		strings.TrimSuffix(report, "}"),
		`{"entries":[` + entry + "," + strings.Replace(entry, ":8080", ":8181", 1) + `],"reporter":"chrome"}`,
	} {
		got, e := m.InspectInto([]byte(header+body), cfg, nil, &w)
		if e != nil || got.Signals&secvec.HTTPProxyReport != 0 || got.Alert != got.Prediction.IsAttack {
			t.Fatalf("unverified metadata changed verdict flags=%d err=%v", got.Signals, e)
		}
	}
	cfg.Limits.MaxRegions = 3
	got, e := m.InspectInto([]byte(header+report), cfg, nil, &w)
	if e != nil || !got.Incomplete || got.Signals&secvec.HTTPProxyReport != 0 || (!got.Alert && !got.Review) {
		t.Fatal("omitted evidence", got.Signals, e)
	}
}

func TestHTTPProfileBeyondTopK(t *testing.T) {
	m, cfg := multiDefaults(t)
	var w secvec.HTTPRegionWorkspace
	defer w.Close()
	cfg.Selection = ragel.RegionSelection{MaxK: 1}
	b, _ := secvec.NewHTTPProfileBuilder(4, 12, 1)
	raw := []byte("GET /browse?a=blue&b=red&c=123 HTTP/1.1\r\n\r\n")
	if e := b.ObserveTrusted(raw, cfg, &w); e != nil {
		t.Fatal(e)
	}
	p, _ := b.Freeze()
	r, e := m.InspectInto(bytes.Replace(raw, []byte("c=123"), []byte("d=123"), 1), cfg, p, &w)
	if e != nil || r.Signals != secvec.HTTPUnknownField || len(r.Regions.Fields) != 1 || r.Regions.Fields[0].Name == "d" || !r.Incomplete {
		t.Fatal("profile missed a field outside K", e, r.Signals)
	}
}
