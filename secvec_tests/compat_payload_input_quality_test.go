package secvec_tests

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"testing"

	"github.com/yaklang/secvec"
)

func TestCleanIdentifiersHaveNoURLOrAuthEvidence(t *testing.T) {
	model, err := secvec.DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 4096; i++ {
		sum := sha256.Sum256([]byte(fmt.Sprintf("warehouse-shipment-%d", i)))
		digest := hex.EncodeToString(sum[:])
		sum[6], sum[8] = sum[6]&15|64, sum[8]&63|128
		u := hex.EncodeToString(sum[:16])
		uuid := u[:8] + "-" + u[8:12] + "-" + u[12:16] + "-" + u[16:20] + "-" + u[20:]
		for _, raw := range []string{digest, uuid} {
			v := secvec.EmbedPayload2xString(raw)
			for dim := secvec.Dim2xSubOpenRedirect; dim <= secvec.Dim2xSubURLAuthorityRisk; dim++ {
				if v[dim] != 0 {
					t.Fatalf("identifier %d has nonzero white-box dimension %d: %g", i, dim, v[dim])
				}
			}
			if model.PredictFast2x(v).IsAttack {
				t.Fatalf("alert on clean identifier %d", i)
			}
		}
	}
}

func TestDecimalDNSLabelKeepsRedirectEvidence(t *testing.T) {
	// Changing digits inside an opaque DNS label should not turn a
	// redirect into evidence for an internal address.
	for _, prefix := range []string{"https:\\\\", "http%3A%5C%5C"} {
		control := secvec.EmbedPayload2xString(prefix + "3214677542.catalog.example/report")
		if control[secvec.Dim2xSubOpenRedirect] < .9 || control[secvec.Dim2xSubURLAuthorityRisk] != 0 {
			t.Fatalf("unexpected redirect control for %q", prefix)
		}
		for _, host := range []string{"3210177542.catalog.example", "80177.SHOP.example", "9901770177.orders.api.example"} {
			v := secvec.EmbedPayload2xString(prefix + host + "/report")
			for _, dim := range []int{secvec.DimPrimSSRFNetScheme, secvec.Dim2xSubURLAuthorityRisk, secvec.Dim2xSubOpenRedirect} {
				if v[dim] != control[dim] {
					t.Errorf("%s%s dimension %d = %g, want %g", prefix, host, dim, v[dim], control[dim])
				}
			}
		}
		for _, host := range []string{"localhost", "0177.0.0.1", "3210177542.catalog.internal", "3210177542.localhost.example", "3210177542.catalog.example@localhost"} {
			if v := secvec.EmbedPayload2xString(prefix + host + "/report"); v[secvec.Dim2xSubURLAuthorityRisk] < .9 {
				t.Errorf("%s%s lost internal authority evidence: %g", prefix, host, v[secvec.Dim2xSubURLAuthorityRisk])
			}
		}
	}
}

func TestIPv6AuthorityUsesAddressScope(t *testing.T) {
	model, err := secvec.DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 256; i++ {
		for _, host := range []string{fmt.Sprintf("::ffff:192.0.2.%d", i), fmt.Sprintf("2001:db8:7f00:%x::2", i)} {
			v := secvec.EmbedPayload2xString("https://[" + host + "]/reports/today")
			if v[secvec.Dim2xSubURLAuthorityRisk] != 0 || model.PredictFast2x(v).IsAttack {
				t.Fatalf("unexpected authority evidence on documentation address %s", host)
			}
		}
	}
	for _, host := range []string{"::", "::1", "fd00::1", "fe90::10", "::ffff:c0a8:0101", "::ffff:100.64.0.1"} {
		v := secvec.EmbedPayload2xString("https://[" + host + "]/reports/today")
		if v[secvec.Dim2xSubURLAuthorityRisk] == 0 {
			t.Errorf("missing internal scope for %s", host)
		}
	}
}

func TestHTTPDissectPathEmbeddedURLAndPooling(t *testing.T) {
	eng, err := secvec.NewDefaultEngine()
	if err != nil {
		t.Fatal(err)
	}
	attacks := []struct {
		name string
		raw  string
		want int
	}{
		{
			name: "PathEmbeddedRawIMDS",
			raw:  "GET /preview/http://169.254.169.254/latest/meta-data/iam/ HTTP/1.1\r\nHost: app.example.com\r\nUser-Agent: Mozilla/5.0\r\n\r\n",
			want: secvec.Dim2xSubURLAuthorityRisk,
		},
		{
			name: "PathEmbeddedMixedEncodedIMDS",
			raw:  "GET /proxy/https%3A//169.254.169.254/latest/meta-data/ HTTP/1.1\r\nHost: app.example.com\r\nUser-Agent: Mozilla/5.0\r\n\r\n",
			want: secvec.Dim2xSubURLAuthorityRisk,
		},
		{
			name: "PathEmbeddedIPv6Loopback",
			raw:  "GET /connect/[::1]/admin HTTP/1.1\r\nHost: app.example.com\r\nUser-Agent: Mozilla/5.0\r\n\r\n",
			want: secvec.Dim2xSubURLAuthorityRisk,
		},
		{
			name: "MultiParamOpenRedirectPooling",
			raw:  "GET /auth/continue?client=portal&locale=en_US&theme=light&next=//evil.attacker.example/login HTTP/1.1\r\nHost: app.example.com\r\nUser-Agent: Mozilla/5.0\r\n\r\n",
			want: secvec.Dim2xSubOpenRedirect,
		},
	}
	for _, tc := range attacks {
		rep := eng.AnalyzeHTTP([]byte(tc.raw), nil, secvec.FlowMeta{})
		if rep.Dissection.Vec2x[tc.want] < 0.75 {
			t.Fatalf("[%s] expected pooled dim %d >= 0.75, got %g", tc.name, tc.want, rep.Dissection.Vec2x[tc.want])
		}
		if rep.Dissection.Vec2x[secvec.Dim2xHTTPMaxParamAtk] < 0.70 {
			t.Fatalf("[%s] expected Dim2xHTTPMaxParamAtk >= 0.70, got %g", tc.name, rep.Dissection.Vec2x[secvec.Dim2xHTTPMaxParamAtk])
		}
		if !rep.TopPayload.IsAttack || len(rep.ParamHits) == 0 {
			t.Fatalf("[%s] expected attack ParamHit, got top=%s (%g) hits=%d", tc.name, rep.TopPayload.Label, rep.TopPayload.Confidence, len(rep.ParamHits))
		}
	}

	benignPathURL := []byte("GET /preview/https://docs.example.org/guides/getting-started HTTP/1.1\r\nHost: app.example.com\r\nUser-Agent: Mozilla/5.0\r\n\r\n")
	benRep := eng.AnalyzeHTTP(benignPathURL, nil, secvec.FlowMeta{})
	if benRep.Dissection.Vec2x[secvec.Dim2xSubURLAuthorityRisk] != 0 || benRep.TopPayload.IsAttack {
		t.Fatalf("unexpected alert on benign path-embedded doc URL: authRisk=%g top=%s", benRep.Dissection.Vec2x[secvec.Dim2xSubURLAuthorityRisk], benRep.TopPayload.Label)
	}
}

func TestHTTPAcceptNegotiation(t *testing.T) {
	engine, err := secvec.NewDefaultEngine()
	if err != nil {
		t.Fatal(err)
	}
	const images = "image/avif,image/webp,image/apng,image/svg+xml,image/*,*/*;q=0.8"
	const video = "video/mp4;codecs='av01',video/mp4;codecs='vp09.00.50.08',"
	for _, accept := range []string{
		images,
		video + images,
		"text/html, application/xhtml+xml, application/signed-exchange;v=b3;q=0.7",
		"IMAGE/WEBP,\timage/* ; Q=1.000, */*;q=0",
		`video/mp4; codecs="avc1.4d002a, mp4a.40.2";q=0.95, audio/*`,
	} {
		req := []byte("GET / HTTP/1.1\r\nHost: bench.example.test\r\nUser-Agent: Mozilla/5.0\r\naCcEpT: " + accept + "\r\n\r\n")
		report := engine.AnalyzeHTTP(req, nil, secvec.FlowMeta{})
		if report.TopPayload.IsAttack || report.RequestVerdict.IsAttack || len(report.ParamHits) != 0 {
			t.Errorf("normal Accept %q produced %s (%s), %d parameter hits", accept, report.TopPayload.Label, report.TopPayload.TriageTier(), len(report.ParamHits))
		}
		for _, param := range report.Dissection.Params {
			if param.Location == secvec.LocHeader && param.Name == "accept" {
				t.Errorf("media preferences entered payload scoring: %q", accept)
			}
		}
	}

	// Each field is inspected independently, including a second Accept line.
	for _, value := range []string{
		"image/webp;q=1.001", "text/plain;q=0.1234", "text/plain;q=0.8;note=review",
		"image/webp;q=0.8, */json", "text/plain;q=0.8,",
		"video/mp4;codecs='av01", `video/mp4;codecs="av01, unlisted/value"`,
	} {
		req := []byte("GET /?accept=receipt HTTP/1.1\r\nAccept: " + images + "\r\nAccept: " + value + "\r\n\r\n")
		dissection := secvec.DissectHTTP(req, nil, secvec.FlowMeta{})
		var gotHeader, gotQuery bool
		for _, param := range dissection.Params {
			if param.Name == "accept" {
				gotHeader = gotHeader || (param.Location == secvec.LocHeader && param.Value == value)
				gotQuery = gotQuery || (param.Location == secvec.LocQuery && param.Value == "receipt")
			}
		}
		if !gotHeader || !gotQuery {
			t.Errorf("Accept %q: inspected header=%t, query parameter=%t", value, gotHeader, gotQuery)
		}
	}
}
