//go:build minirehs_regions

package secvec

import (
	"encoding/json"
	"net/url"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func scalarRequests(s string) [][]byte {
	q := "v=" + url.QueryEscape(s)
	body, _ := json.Marshal(map[string]string{"v": s})
	return [][]byte{
		[]byte("GET /?" + q + " HTTP/1.1\r\n\r\n"),
		bulkRequest("application/x-www-form-urlencoded", q),
		bulkRequest("application/json", string(body)),
		bulkRequest("multipart/form-data; boundary=ExampleX", string(formBody(formPart("v", "", []byte(s))))),
		[]byte("GET / HTTP/1.1\r\nX-Label: " + s + "\r\n\r\n"),
		[]byte("GET / HTTP/1.1\r\nCookie: v=" + strings.ReplaceAll(url.QueryEscape(s), "+", "%20") + "\r\n\r\n"),
	}
}

func TestScalarProofStorage(t *testing.T) {
	samples := [][]byte{[]byte(`<base href=\"https://example.invalid/\">`), []byte(`panel.innerHTML = location.\u0068ash`), []byte(`sh -c \"pwd\"`)}
	for _, raw := range samples {
		if got := escapedJSONProof(raw); got.family == "" {
			t.Fatalf("missing evidence for %q", raw)
		}
	}
	if _, ok := decodeJSONField(samples[1], nil, true); ok {
		t.Fatal("ambiguous escaped name trusted by a benign proof")
	}
	if n := testing.AllocsPerRun(100, func() {
		for _, raw := range samples {
			escapedJSONProof(raw)
		}
	}); n != 0 {
		t.Fatalf("per-field heap allocation: %g", n)
	}
}

func TestIsolatedBrowserPair(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	for _, pair := range []string{"%3Cbase%20href=%22https%3A%2F%2Fcdn.example.invalid%2F%22%3E", "%3Fcallback=window.name"} {
		for _, raw := range [][]byte{bulkRequest("application/x-www-form-urlencoded", pair), []byte("GET /?" + pair + " HTTP/1.1\r\n\r\n")} {
			r, err := d.DetectInto(raw, cfg, nil, w)
			if err != nil || !r.Alert || r.Evidence.Kind != HTTPBehaviorActiveMarkup || r.Evidence.Track != ragel.TrackDecoded {
				t.Errorf("pair %q alert=%v evidence=%+v err=%v", pair, r.Alert, r.Evidence, err)
			}
		}
	}
	for _, s := range []string{"link.href=location.hash", "panel.innerHTML=location.hash", "field=<base href='https://example.invalid'>"} {
		if pairedBrowserFragment([]byte(s)) {
			t.Errorf("joined name and value %q", s)
		}
	}
}

func TestSQLWholeTransport(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"item'; SELECT qty FROM ledger --", strings.Repeat("x", 3300) + "' OR 12=13--"} {
		for i, b := range scalarRequests(s) {
			r, err := d.DetectInto(b, cfg, nil, w)
			if err != nil || !r.Alert {
				t.Errorf("mode %d len %d evidence=%+v err=%v", i, len(s), r.Evidence, err)
			}
		}
	}
	for _, s := range []string{`12\tand\t7=8`, `-35\tor\t45<>47`, `12 \\x61nd 3=4`} {
		if got := escapedJSONProof([]byte(s)); got.family != ClassSQLi {
			t.Errorf("no complete relation %q", s)
		}
	}
	for _, s := range []string{`12\tand\t7=`, `report\t12 and 7=8`, `SELECT \\x63\\x61\\x74 FROM inventory`, `12\tand\t7=8\u`} {
		if got := escapedJSONProof([]byte(s)); got.family != "" {
			t.Errorf("unbound relation %q", s)
		}
	}
}
