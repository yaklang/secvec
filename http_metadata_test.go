package secvec

import (
	"strings"
	"testing"
)

func TestHTTPMetadataFalsePositives(t *testing.T) {
	engine, err := NewDefaultEngine()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, target, header string
	}{
		{"modified", "/", "If-Modified-Since: Wed, 21 Oct 2015 07:28:00 GMT"},
		{"entity tag", "/", "If-None-Match: \"22164965-c0f\""},
		{"empty cookie", "/", `Cookie: previous=""`},
		{"quoted ID", "/", `Cookie: visitor="8d0e5c35c8ec4219"`},
		{"visit counters", "/", "Cookie: visit=7kbxd8%7C1728351411000%7C13%7C1%7Ca.example.org%2Fcollect"},
		{"session", "/", "Cookie: session=2$752783359_ABC4-728FAABA437FC2AFBEDD4B3E10BEDDB-0e0"},
		{"visitor id", "/", "Cookie: visitor=id:123-ABC-456&token:_mch-example.org-1728351411000-49325"},
		{"timestamps", "/", "Cookie: times=1728351411000%7C1%7C1728351412000%7C%7C"},
		{"counters", "/", "Cookie: state=org_user:B56AEEE5FDDE63B15BF8CE46933EBB0F$_visits:4$_now:1728351411000$session:1728351411132%3Bexp-session"},
		{"array marker", "/", "Cookie: flags=%5B%5BB%5D%5D"},
		{"matrix parameter", "/activity;src=12345678;type=shopping;cat=retail;ord=1728351411000;v=1", ""},
		{"UTF-8 name", "/?city=Espa%C3%B1a", ""},
		{"clock", "/", "Cookie: metrics=1%241728351411%3A42.02589412%3A%3A"},
		{"visitor metrics", "/", "Cookie: visitor_0123456789%40org=1728351411|MCIDTS|19995|MCMID|55770067919477794108674665223082153551|MCAAMLH-1728351411|7|MCAAMB-1728351411|D5104DC76695721DB80704BB7B4D7C03|MCOPTOUT-1728351411s|NONE|vVersion|5.1.1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := "GET " + tc.target + " HTTP/1.1\r\nHost: shop.example.test\r\n" + tc.header + "\r\n\r\n"
			rep := engine.AnalyzeHTTP([]byte(raw), nil, FlowMeta{})
			if len(rep.ParamHits) > 0 || rep.TopPayload.IsAttack || rep.RequestVerdict.IsAttack {
				t.Errorf("normal request flagged: top=%s (%s), request=%s, hits=%d",
					rep.TopPayload.Label, rep.TopPayload.TriageTier(), rep.RequestVerdict.Label, len(rep.ParamHits))
			}
		})
	}
}

func TestHTTPMetadataExplainsSingleField(t *testing.T) {
	engine, err := NewDefaultEngine()
	if err != nil {
		t.Fatal(err)
	}
	raw := []byte("GET / HTTP/1.1\r\nIf-None-Match: \"22164965-c0f\"\r\n\r\n")
	top := engine.AnalyzeHTTP(raw, nil, FlowMeta{}).TopPayload
	if top.Label != ClassBenignStructured || top.TriageTier() != TierBenign ||
		top.ExplanationCN == "" || top.BriefCN() != top.ExplanationCN {
		t.Errorf("expected a structural verdict without an estimated probability, got %q", top.BriefCN())
	}
}

func TestHTTPMetadataDoesNotHideSibling(t *testing.T) {
	engine, err := NewDefaultEngine()
	if err != nil {
		t.Fatal(err)
	}
	const record = "id:123-ABC-456&token:_mch-example.org-1728351411000-49325"
	const probe = "%3Csvg%2Fonload%3Dalert(1)%3E"
	for _, value := range []string{probe, record + probe} {
		raw := "GET / HTTP/1.1\r\nIf-Modified-Since: Wed, 21 Oct 2015 07:28:00 GMT\r\n" +
			"Cookie: visit=" + record + "; visit=" + value + "\r\n\r\n"
		rep := engine.AnalyzeHTTP([]byte(raw), nil, FlowMeta{})
		if len(rep.ParamHits) != 1 || rep.ParamHits[0].Value != value || !rep.TopPayload.IsAttack {
			t.Errorf("expected only the second cookie to trigger, got %d hits, top=%s", len(rep.ParamHits), rep.TopPayload.Label)
		}
		var foundRecord bool
		for _, param := range rep.Dissection.Params {
			if param.Location == LocCookie && param.Name == "visit" && param.Value == record {
				foundRecord = true
			}
		}
		if !foundRecord {
			t.Error("missing visitor record in dissection")
		}
	}
}

func TestHTTPMetadataRequiresCompleteField(t *testing.T) {
	const record = "1728351411000%7C1%7C1728351412000%7C%7C"
	for _, tc := range []struct {
		loc         ParamLocation
		name, value string
	}{
		{LocCookie, "metrics", record + "%"},
		{LocCookie, "metrics", record + "%0a"},
		{LocCookie, "visitor", `"8d0e5c35c8ec4219"suffix`},
		{LocCookie, "visitor", `"8d0e5c35c8ec4219%00"`},
		{LocCookie, "metrics", strings.ReplaceAll(record, "%7C", "%257C")},
		{LocCookie, "id%0a", record},
		{LocCookie, "__proto__", record},
		{LocCookie, "name..path", record},
		{LocQuery, "select", "Espa%C3%B1a"},
		{LocCookie, "_overflow", record},
		{LocQuery, "metrics", record},
		{LocHeader, "if-none-match", `"6695721d-976" extra`},
		{LocHeader, "if-modified-since", "Wed, 31 Feb 2015 07:28:00 GMT"},
		{LocQuery, "name", "awww%F1tn"},
		{LocQuery, "name", "Espa%C3%B1a%00"},
		{LocQuery, "name", "Espa%C3%B1a%F1"},
		{LocBody, "name", "Espa%C3%B1a"},
	} {
		var metadata httpMetadata
		slot := ParamSlot{Location: tc.loc, Name: tc.name, Value: tc.value}
		if metadata.matches(&slot, ClassCMDi, &FlowDissection{}, nil) {
			t.Errorf("unexpected metadata match on %s/%s %q", tc.loc, tc.name, tc.value)
		}
	}
	var metadata httpMetadata
	slot := ParamSlot{Location: LocCookie, Name: "metrics", Value: record}
	for _, dim := range []int{DimPrimCmdBinOS, DimReconScannerSignal, DimEvasionUnicodeSplit, Dim2xShortProbeRisk, Dim2xSubURLAuthorityRisk} {
		slot.Vec2x[dim] = 1
		if metadata.matches(&slot, ClassCMDi, &FlowDissection{}, nil) {
			t.Errorf("metadata overrode evidence from dimension %d", dim)
		}
		slot.Vec2x[dim] = 0
	}
}

type metadataPolicyStage struct{}

func (metadataPolicyStage) Name() string { return "custom_policy" }
func (metadataPolicyStage) EvaluateSlice([]float32) (Prediction, bool) {
	return Prediction{Label: "custom", IsAttack: true, Confidence: 1}, true
}

func TestHTTPMetadataPreservesCustomStage(t *testing.T) {
	engine := Engine{PayloadChain: NewChain(PolicyCascade, metadataPolicyStage{})}
	raw := []byte("GET / HTTP/1.1\r\nIf-None-Match: \"22164965-c0f\"\r\n\r\n")
	rep := engine.AnalyzeHTTP(raw, nil, FlowMeta{})
	if len(rep.ParamHits) != 1 || rep.TopPayload.Label != "custom" {
		t.Error("metadata overrode custom policy")
	}
}

func TestHTTPReportedProxyAddress(t *testing.T) {
	engine, err := NewDefaultEngine()
	if err != nil {
		t.Fatal(err)
	}
	const head = "POST /reports HTTP/1.1\r\nHost: collector.example.org\r\nContent-Type: application/json; charset=utf-8\r\n\r\n"
	const entry = `{"http_response_code":200,"network_changed":false,"protocol":"HTTP","request_age_ms":840,"request_elapsed_ms":204,"sample_rate":0.1,"server_ip":"127.0.0.1:8080","status":"ok","url":"https://shop.example.org/","was_proxied":true}`
	const report = `{"entries":[` + entry + `],"reporter":"chrome"}`
	for _, body := range []string{report, `{"entries":[` + entry + "," + entry + `],"reporter":"chrome"}`} {
		rep := engine.AnalyzeHTTP([]byte(head+body), nil, FlowMeta{})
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
		rep := engine.AnalyzeHTTP([]byte(head+body), nil, FlowMeta{})
		if len(rep.ParamHits) == 0 || rep.ParamHits[0].Name != "server_ip" {
			t.Errorf("missing server_ip alert for non-report %s", body)
		}
	}
	otherURL := strings.Replace(report, "https://shop.example.org/", "https://169.254.169.254/latest/meta-data/", 1)
	rep := engine.AnalyzeHTTP([]byte(head+otherURL), nil, FlowMeta{})
	foundURL := false
	for _, h := range rep.ParamHits {
		if h.Name == "server_ip" {
			t.Error("unrelated URL restored a false positive on the local proxy")
		}
		if h.Name == "url" && h.Verdict.Label == ClassSSRF {
			foundURL = true
		}
	}
	if !foundURL {
		t.Error("missing independent alert on the reported URL")
	}
}
