//go:build secvec_accuracy_wip

package secvec_tests

import (
	"github.com/yaklang/secvec"
	"strings"
	"testing"
)

func TestHTTPMetadataExplainsSingleField(t *testing.T) {
	engine, err := secvec.NewDefaultEngine()
	if err != nil {
		t.Fatal(err)
	}
	raw := []byte("GET / HTTP/1.1\r\nIf-None-Match: \"22164965-c0f\"\r\n\r\n")
	top := engine.AnalyzeHTTP(raw, nil, secvec.FlowMeta{}).TopPayload
	if top.Label != secvec.ClassBenignStructured || top.TriageTier() != secvec.TierBenign ||
		top.ExplanationCN == "" || top.BriefCN() != top.ExplanationCN {
		t.Errorf("expected a structural verdict without an estimated probability, got %q", top.BriefCN())
	}
}

func TestHTTPMetadataDoesNotHideSibling(t *testing.T) {
	engine, err := secvec.NewDefaultEngine()
	if err != nil {
		t.Fatal(err)
	}
	const record = "id:123-ABC-456&token:_mch-example.org-1728351411000-49325"
	const probe = "%3Csvg%2Fonload%3Dalert(1)%3E"
	for _, value := range []string{probe, record + probe} {
		raw := "GET / HTTP/1.1\r\nIf-Modified-Since: Wed, 21 Oct 2015 07:28:00 GMT\r\n" +
			"Cookie: visit=" + record + "; visit=" + value + "\r\n\r\n"
		rep := engine.AnalyzeHTTP([]byte(raw), nil, secvec.FlowMeta{})
		if len(rep.ParamHits) != 1 || rep.ParamHits[0].Value != value || !rep.TopPayload.IsAttack {
			t.Errorf("expected only the second cookie to trigger, got %d hits, top=%s", len(rep.ParamHits), rep.TopPayload.Label)
		}
		var foundRecord bool
		for _, param := range rep.Dissection.Params {
			if param.Location == secvec.LocCookie && param.Name == "visit" && param.Value == record {
				foundRecord = true
			}
		}
		if !foundRecord {
			t.Error("missing visitor record in dissection")
		}
	}
}

func TestHTTPMetadataPreservesCustomStage(t *testing.T) {
	engine := secvec.Engine{PayloadChain: secvec.NewChain(secvec.PolicyCascade, metadataPolicyStage{})}
	raw := []byte("GET / HTTP/1.1\r\nIf-None-Match: \"22164965-c0f\"\r\n\r\n")
	rep := engine.AnalyzeHTTP(raw, nil, secvec.FlowMeta{})
	if len(rep.ParamHits) != 1 || rep.TopPayload.Label != "custom" {
		t.Error("metadata overrode custom policy")
	}
}

func TestHTTPReportedProxyAddress(t *testing.T) {
	engine, err := secvec.NewDefaultEngine()
	if err != nil {
		t.Fatal(err)
	}
	const head = "POST /reports HTTP/1.1\r\nHost: collector.example.org\r\nContent-Type: application/json; charset=utf-8\r\n\r\n"
	const entry = `{"http_response_code":200,"network_changed":false,"protocol":"HTTP","request_age_ms":840,"request_elapsed_ms":204,"sample_rate":0.1,"server_ip":"127.0.0.1:8080","status":"ok","url":"https://shop.example.org/","was_proxied":true}`
	const report = `{"entries":[` + entry + `],"reporter":"chrome"}`
	for _, body := range []string{report, `{"entries":[` + entry + "," + entry + `],"reporter":"chrome"}`} {
		rep := engine.AnalyzeHTTP([]byte(head+body), nil, secvec.FlowMeta{})
		if rep.TopPayload.IsAttack || rep.RequestVerdict.IsAttack || len(rep.ParamHits) != 0 {
			t.Errorf("proxied browser report flagged as %s", rep.TopPayload.Label)
		}
	}
	for _, body := range []string{
		`{"server_ip":"127.0.0.1:8080"}`,
		strings.Replace(report, `"was_proxied":true`, `"was_proxied":false`, 1),
		strings.Replace(report, `"server_ip":`, `"server_ip":"127.0.0.1:8080","server_ip":`, 1),
		strings.Replace(report, `"url":`, `"url":"https://example.org/","url":`, 1),
		strings.Replace(report, `"request_age_ms":840,`, "", 1),
		strings.Replace(report, `"reporter":`, `"unknown":1,"reporter":`, 1),
		report + "{}",
	} {
		rep := engine.AnalyzeHTTP([]byte(head+body), nil, secvec.FlowMeta{})
		if len(rep.ParamHits) == 0 || rep.ParamHits[0].Name != "server_ip" {
			t.Errorf("missing server_ip alert for non-report %s", body)
		}
	}
	otherURL := strings.Replace(report, "https://shop.example.org/", "https://169.254.169.254/latest/meta-data/", 1)
	rep := engine.AnalyzeHTTP([]byte(head+otherURL), nil, secvec.FlowMeta{})
	foundURL := false
	for _, h := range rep.ParamHits {
		if h.Name == "server_ip" {
			t.Error("unrelated URL restored a false positive on the local proxy")
		}
		if h.Name == "url" && h.Verdict.Label == secvec.ClassSSRF {
			foundURL = true
		}
	}
	if !foundURL {
		t.Error("missing independent alert on the reported URL")
	}
}
