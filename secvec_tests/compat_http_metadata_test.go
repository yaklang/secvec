package secvec_tests

import (
	"testing"

	"github.com/yaklang/secvec"
)

func TestHTTPMetadataFalsePositives(t *testing.T) {
	engine, err := secvec.NewDefaultEngine()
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
			rep := engine.AnalyzeHTTP([]byte(raw), nil, secvec.FlowMeta{})
			if len(rep.ParamHits) > 0 || rep.TopPayload.IsAttack || rep.RequestVerdict.IsAttack {
				t.Errorf("normal request flagged: top=%s (%s), request=%s, hits=%d",
					rep.TopPayload.Label, rep.TopPayload.TriageTier(), rep.RequestVerdict.Label, len(rep.ParamHits))
			}
		})
	}
}

type metadataPolicyStage struct{}

func (metadataPolicyStage) Name() string { return "custom_policy" }

func (metadataPolicyStage) EvaluateSlice([]float32) (secvec.Prediction, bool) {
	return secvec.Prediction{Label: "custom", IsAttack: true, Confidence: 1}, true
}
