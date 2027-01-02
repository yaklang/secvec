//go:build minirehs_regions

package secvec_tests

import (
	"fmt"

	"reflect"

	"testing"

	"github.com/yaklang/secvec"
)

func businessRequest(body string) []byte {
	return []byte(fmt.Sprintf("POST /api HTTP/1.1\r\nHost: example.test\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", len(body), body))
}

func businessQuery(q string) []byte {
	return []byte("GET /api?" + q + " HTTP/1.1\r\nHost: example.test\r\n\r\n")
}

func businessForm(body string) []byte {
	return []byte(fmt.Sprintf("POST /api HTTP/1.1\r\nHost: example.test\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: %d\r\n\r\n%s", len(body), body))
}

func businessWorker(t testing.TB) (*secvec.HTTPDetector, secvec.HTTPMultiConfig) {
	t.Helper()
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := secvec.DefaultHTTPScreenConfig()
	if err != nil {
		t.Fatal(err)
	}
	return d, cfg
}

// The extra observer can request token coordinates but cannot change
// scoring, admission, evidence, coverage or a public structure budget.
func FuzzBusinessObservation(f *testing.F) {
	d, cfg := businessWorker(f)
	for _, body := range []string{
		`{"query":"query Get($n: Int) { list(first: $n) }","variables":{"n":3},"operationName":"Get"}`,
		`[{"query":"query List {items}"},{"operationName":"List"}]`,
		`{"role":"writer","content":"book","query":null,"query":{}}`,
		`{"messages":[{"content":[{"text":"Hello there","type":"text"}],"role":"user"},{"role":"assistant","content":"Hi"}]}`,
		`{"messages":[{"role":"user","role":null,"content":[{"type":"text","text":true}]}]}`,
		`{"messages":[{"role":"assistant","content":[{"type":"output_text","text":"Hi"}]}]}`,
		`{"metric":"temp","value":-1.25,"nested":[{"sku":1,"qty":0}]}`,
		`{"variables":{"a":null},"query":"query A($a: ID) { title(id: $a) }","variables":{}}`,
		`{"query":"query List {items}","operationName":`,
	} {
		f.Add(body, false)
		f.Add(body, true)
	}
	f.Fuzz(func(t *testing.T, body string, extra bool) {
		if len(body) > 2048 {
			return
		}
		var plain, observed secvec.HTTPRegionWorkspace
		defer plain.Close()
		defer observed.Close()
		if extra {
			for _, w := range []*secvec.HTTPRegionWorkspace{&plain, &observed} {
				if err := w.SetStructureOptions(secvec.HTTPStructureOptions{Mode: secvec.HTTPStructureAll}); err != nil {
					t.Fatal(err)
				}
			}
		}
		raw := businessRequest(body)
		base, e := d.DetectInto(raw, cfg, nil, &plain)
		got, summary, err := d.DetectBusinessInto(raw, cfg, nil, &observed)
		if !reflect.DeepEqual(e, err) || !reflect.DeepEqual(base, got) || plain.StructureStats() != observed.StructureStats() {
			t.Fatal("business observation changed detection")
		}
		if summary.Complete() && (err != nil || got.Incomplete) || summary.Conflict() && summary.Signals()&secvec.HTTPBusinessNamedOperation != 0 {
			t.Fatal("inconsistent business summary")
		}
	})
}
