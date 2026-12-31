//go:build minirehs_regions

package secvec

import (
	"testing"

	"github.com/yaklang/secvec/plans"
)

// Repeated length names are a shared model feature even when both
// numeric values agree. A conflicting value is stronger wire evidence.
func TestCommittedFramingCoordinate(t *testing.T) {
	var w HTTPRegionWorkspace
	defer w.Close()
	var f FlowWorkspace
	const length = "Content-Length: 3\r\n"
	const te = "Transfer-Encoding: chunked\r\n"
	for _, test := range []struct {
		headers string
		anomaly float32
		wire    HTTPSmugglingFlags
	}{
		{length + length, 1, 0},
		{length, 0, 0},
		{length + "Content-Length: 4\r\n", 1, HTTPSmuggleCLConflict},
		{te + length, 1, HTTPSmuggleCLTEDesync},
		{length + te, 1, HTTPSmuggleCLTEDesync},
		{length, 0, 0},
	} {
		req := []byte("POST /?item=17 HTTP/1.1\r\n" + test.headers + "\r\nx=7")
		hb := EmbedHTTP2x(req, nil, FlowMeta{})
		if a := hb[Dim2xHTTPWAFBypassHdr]; a != test.anomaly {
			t.Errorf("global anomaly %g want %g", a, test.anomaly)
		}
		_, params := DissectHTTPParamsInto(req, nil, &f)
		if len(params) == 0 {
			t.Fatal("lost query")
		}
		for i, row := range params {
			if a := row[DimHTTPParamProtocolAnomaly]; a != test.anomaly {
				t.Errorf("param %d anomaly %g want %g", i, a, test.anomaly)
			}
		}
		fields, err := SelectHTTPRegionsInto(req, HTTPRegionConfig{}, &w)
		if err != nil || fields.Stats.Smuggling&(HTTPSmuggleCLConflict|HTTPSmuggleCLTEDesync) != test.wire {
			t.Errorf("smuggling flags %x want %x err %v", fields.Stats.Smuggling, test.wire, err)
		}
	}
}

func TestCommittedAuthorityIsolation(t *testing.T) {
	var fs FieldSession
	var w HTTPRegionWorkspace
	defer w.Close()
	for _, c := range []struct {
		raw            string
		host, operands int
		syntax         bool
	}{
		{"GET /?host=one HTTP/1.1\r\nHoSt: app.example\r\nCookie: host=two\r\n\r\n", 1, 0, false},
		{"POST / HTTP/1.1\r\nContent-Type: application/json\r\n\r\n{\"host\":\"other.example\"}", 0, 0, false},
		{"GET / HTTP/1.1\r\nHost: a.example/b\r\n\r\n", 1, 1, true},
		{"GET / HTTP/1.1\r\nHost: app.example:443\r\n\r\n", 1, 0, false},
	} {
		input := []byte(c.raw)
		for cut := 0; cut <= len(input); cut++ {
			seen := 0
			err := fs.ResetHTTP(plans.FlowRequest, 17, func(res FieldResult) {
				if res.Identity.Property.Role != plans.HeaderHost {
					return
				}
				switch res.Identity.Part {
				case plans.FlowHeaderName:
				case plans.FlowHeaderValue:
					seen++
					if res.Signals.Line.ID != plans.SeriesHost {
						t.Fatal("no authority column")
					}
				default:
					t.Errorf("authority role escaped into %v", res.Identity.Part)
				}
			})
			if err != nil {
				t.Fatal(err)
			}
			if _, err = fs.Feed(input[:cut], false); err != nil {
				t.Fatal(err)
			}
			if _, err = fs.Feed(input[cut:], true); err != nil || seen != c.host {
				t.Fatalf("cut %d hosts=%d want %d err=%v", cut, seen, c.host, err)
			}
		}
		report, err := SelectHTTPRegionsInto(input, HTTPRegionConfig{}, &w)
		n := 0
		for _, f := range report.Fields {
			if f.Location == LocHeader && f.Name == "host" {
				n++
			}
		}
		if n != c.operands || err != nil || (report.Stats.TrustHeaders&HTTPTrustSyntaxInjection != 0) != c.syntax {
			t.Errorf("authority operands=%d flags=%x err=%v", n, report.Stats.TrustHeaders, err)
		}
	}
}

func TestCommittedHeaderRoutingIsNotAnomaly(t *testing.T) {
	const head = "GET /?q=blue HTTP/1.1\r\nHost: store.example\r\n"
	for _, h := range []string{
		"Sec-CH-UA-Platform: \"Linux\"\r\n",
		"Sec-CH-UA: \"Example\";v=\"1\", \"Brand(Compat)\";v=\"7\"\r\n",
	} {
		_, params := DissectHTTPParamsInto([]byte(head+h+"\r\n"), nil, new(FlowWorkspace))
		if len(params) == 0 || params[0][DimHTTPParamProtocolAnomaly] != 0 {
			t.Errorf("presentation mark changed framing coordinate (%d fields)", len(params))
		}
	}
}

func TestCommittedTypedHeaderInventoryAndRanking(t *testing.T) {
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := DefaultHTTPScreenConfig()
	if err != nil {
		t.Fatal(err)
	}
	var w HTTPRegionWorkspace
	defer w.Close()
	for _, c := range []struct {
		name, value string
		compete     bool
	}{
		{"Sec-CH-UA-Platform", "\"Linux\"", false},
		{"Sec-CH-UA-Platform", "\"Linux\"; key=changed", true},
		{"Sec-CH-UA-Platform", "\"Linux\"", false},
	} {
		wire := []byte("GET /catalog?k=v HTTP/1.1\r\n" + c.name + ": " + c.value + "\r\n\r\n")
		report, err := SelectHTTPRegionsInto(wire, HTTPRegionConfig{}, &w)
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, f := range report.Fields {
			if f.Location == LocHeader {
				found = true
			}
		}
		if !found {
			t.Fatal("unfiltered inventory dropped the marked field")
		}
		n := 0
		w.ObserveRankFacts(func(f HTTPRankFacts, _ float32) {
			if f.Source.Identity.Part == plans.FlowHeaderValue {
				n++
			}
		})
		_, err = d.DetectInto(wire, cfg, nil, &w)
		w.ObserveRankFacts(nil)
		if err != nil || (n > 0) != c.compete {
			t.Errorf("ranked header count %d, want candidate=%t err=%v", n, c.compete, err)
		}
	}
}
