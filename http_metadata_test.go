package secvec

import (
	"regexp"
	"strings"
	"testing"
)

func TestHTTPMetadataMatchers(t *testing.T) {
	const clock = "1728351411000"
	const counterTail = "|" + clock + "|1|2|a-b.example.org/path"
	const tokenHead = "id:123-ABC-456&token:_mch-"
	const tokenTail = "-" + clock + "-42"
	const metricPairs = "|MCA|1|MCB|2|MCC|3"
	const sessionPairs = "$a:1$_:2$z9:a_.-"
	hex16 := strings.Repeat("aF09", 4)
	hex64 := strings.Repeat(hex16, 4)
	trace := "$123456_" + strings.Repeat("A", 24) + "-0a0"
	for _, tc := range []struct {
		name    string
		match   func(string) bool
		pattern string
		valid   []string
		invalid []string
	}{
		{
			"etag", matchHTTPHexETag, `^(?:W/)?"[[:xdigit:]]{8,64}(?:-[[:xdigit:]]{1,16})?"$`,
			[]string{`"01234aBc"`, `W/"` + hex64 + "-" + hex16 + `"`, `"01234567-f"`},
			[]string{`w/"01234567"`, `"1234567"`, `"` + hex64 + `0"`, `"01234567-"`, `"01234567-` + hex16 + `f"`},
		},
		{
			"trace", matchTraceID, `^-?[0-9]{1,3}(?:\$[0-9]{6,12}_[A-Za-z0-9]{6,12})*\$[0-9]{6,12}_[A-Za-z0-9_-]{24,64}-[0-9]+[a-z][0-9]+$`,
			[]string{
				"1" + trace, "-123$123456_abc123$123456789012_abcdefABC123" + trace,
				"12$123456789012_" + strings.Repeat("a-_0", 16) + "-123z456",
				"0$123456_" + strings.Repeat("-", 24) + "-0e0",
			},
			[]string{
				"1234" + trace, "1$12345_abc123" + trace, "1$123456_abc-12" + trace,
				"1$123456_abcde" + trace, "1$123456_abcdefghijklm" + trace,
				"1$123456_" + strings.Repeat("x", 23) + "-0a0",
				"1$123456_" + strings.Repeat("x", 65) + "-0a0", "1" + trace + "-1A2",
			},
		},
		{
			"counters", matchVisitCounters, `^(?:[[:xdigit:]]{16,64}\|)?[A-Za-z0-9]{3,12}\|[0-9]{13}\|[0-9]{1,6}\|[0-9]{1,2}\|(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}(?:/[A-Za-z0-9_-]+)+$`,
			[]string{
				"aZ0" + counterTail, hex16 + "|abc" + counterTail + "/_-/0",
				hex64 + "|123456789012|" + clock + "|123456|12|-.ab/c",
			},
			[]string{
				hex16[:15] + "|abc" + counterTail, hex64 + "0|abc" + counterTail,
				"12" + counterTail, "1234567890123" + counterTail, "abc" + counterTail + "/",
				"abc|" + clock + "|1234567|1|a.org/x", "abc|" + clock + "|1|123|a.org/x",
				"abc|" + clock + "|1|2|a..org/x", "abc|" + clock + "|1|2|a.b/x", "abc|" + clock + "|1|2|ab/x",
			},
		},
		{
			"times", matchVisitTimes, `^[0-9]{13}\|[0-9]+\|[0-9]{13}\|\|$`,
			[]string{clock + "|0|" + clock + "||", clock + "|" + strings.Repeat("1", 70) + "|" + clock + "||"},
			[]string{clock + "||" + clock + "||", clock + "|0|" + clock + "|", "0" + clock + "|1|" + clock + "||"},
		},
		{
			"token", matchVisitorToken, `^id:[0-9]{3}-[A-Z]{3}-[0-9]{3}&token:_mch-(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}-[0-9]{13}-[0-9]+$`,
			[]string{tokenHead + "a.ab" + tokenTail, tokenHead + "a-1.--.c-D.co.uk-" + clock + "-0"},
			[]string{
				tokenHead + "com" + tokenTail, tokenHead + "a.c0" + tokenTail, tokenHead + "a.xy-" + tokenTail,
				tokenHead + "a.org-" + clock[1:] + "-2", tokenHead + "a.org-" + clock + "--2", tokenHead + "a.org-" + clock + "-",
			},
		},
		{
			"visitor metrics", matchVisitorMetrics, `^-?[0-9]{8,10}(?:\|(?:MC[A-Z]+|vVersion)(?:-[0-9]{10}s?)?\|[A-Za-z0-9_.-]+){4,}$`,
			[]string{
				"12345678" + metricPairs + "|vVersion|1.2.3",
				"-1234567890" + metricPairs + "|MCXYZ-1234567890s|.-_|vVersion-0000000000|a",
			},
			[]string{
				"12345678" + metricPairs, "1234567" + metricPairs + "|MCD|4",
				"12345678901" + metricPairs + "|MCD|4", "12345678" + metricPairs + "|MC|4",
				"12345678" + metricPairs + "|MCD-|4", "12345678" + metricPairs + "|MCD-123456789s|4",
			},
		},
		{
			"session metrics", matchSessionMetrics, `^[A-Za-z_][A-Za-z_0-9]*:[[:xdigit:]]{16,64}(?:\$[A-Za-z_][A-Za-z_0-9]*:[A-Za-z0-9_.-]+(?:;exp-(?:session|[0-9]{13}))?){3,}$`,
			[]string{
				"_:" + hex16 + sessionPairs,
				"a_9:" + hex64 + "$_7:0;exp-session" + sessionPairs + ";exp-" + clock,
			},
			[]string{
				"0:" + hex16 + sessionPairs, "a:" + hex16[:15] + sessionPairs, "a:" + hex64 + "0" + sessionPairs,
				"a:" + hex16 + "$a:1$b:2", "a:" + hex16 + sessionPairs + ";exp-" + clock[1:],
				"a:" + hex16 + sessionPairs + ";exp-session;exp-session",
			},
		},
		{
			"clock", matchMetricClock, `^[0-9]+\$[0-9]{10}:[0-9]+\.[0-9]+::$`,
			[]string{"1$1234567890:0.0::", "123$0000000000:42.123456789::"},
			[]string{"1$123456789:0.0::", "1$12345678901:0.0::", "1$1234567890:.0::", "1$1234567890:0.::"},
		},
		{
			"preferences", matchPreferenceFlags, `^\{"[A-Za-z][A-Za-z0-9_-]*":(?:true|false)(?:,"[A-Za-z][A-Za-z0-9_-]*":(?:true|false))+\}$`,
			[]string{`{"a":true,"B":false}`, `{"a_1-":false,"Z":true,"Z":true}`},
			[]string{`{}`, `{"a":true}`, `{"a":true, "b":false}`, `{"1":true,"b":true}`, `{"a":True,"b":true}`},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			re := regexp.MustCompile(tc.pattern)
			check := func(s string) bool {
				t.Helper()
				want := re.MatchString(s)
				if got := tc.match(s); got != want {
					t.Fatalf("%q: got %t, want %t", s, got, want)
				}
				return want
			}
			for _, s := range append(tc.invalid, "") {
				if check(s) {
					t.Fatalf("invalid seed accepted: %q", s)
				}
			}
			for _, s := range tc.valid {
				if !check(s) {
					t.Fatalf("valid seed rejected: %q", s)
				}
				check(s + "\n")
				for i := range len(s) {
					check(s[:i] + s[i+1:])
					check(s[:i] + s[i:i+1] + s[i:])
					for _, c := range []byte("0Az-_.|$:/\x00\xff") {
						check(s[:i] + string([]byte{c}) + s[i+1:])
					}
				}
			}
			if n := testing.AllocsPerRun(100, func() {
				for _, s := range tc.valid {
					tc.match(s)
				}
			}); n != 0 {
				t.Fatalf("allocated %g times", n)
			}
		})
	}
}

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
