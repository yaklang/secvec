//go:build minirehs_regions && secvec_accuracy_wip

package secvec_tests

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
	"strconv"
	"testing"
)

func TestScreenQuotedRecordEvidence(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	cfg.Selection = ragel.RegionSelection{MaxK: 16}
	const head = "POST / HTTP/1.1\r\nContent-Type: application/json\r\n\r\n"
	const ctx = `"@context":"https://schema.org"`
	const typ = `"@type":"Article"`
	for _, tc := range []struct {
		value string
		risk  bool
	}{
		{`{` + ctx + `,` + typ + `}`, false},
		{`{` + typ + `,"a":0,` + ctx + `}`, false},
		{`{` + ctx + `,"@type":"example.Widget"}`, true},
		{`{` + ctx + `,` + typ + `,` + typ + `}`, true},
		{`[{` + ctx + `},{` + typ + `}]`, true},
		{`{` + ctx + `,` + typ + `,"other":"java.io.Reader"}`, true},
		{`{` + ctx + `,` + typ + `,"other":"ObjectDataProvider"}`, true},
		{`{` + ctx + `,` + typ + `,"other":"%41"}`, true},
		{`{` + ctx + `,` + typ, true},
	} {
		data := []byte(head + `{"nested":` + strconv.Quote(tc.value) + `,"next":"kept"}`)
		out, err := d.DetectInto(data, cfg, nil, w)
		if err != nil || out.Incomplete {
			t.Fatal(err, out.Regions.Stats)
		}
		count := 0
		for _, f := range out.Regions.Fields {
			if f.Name == "nested" {
				count++
				if x := f.Vector[secvec.Dim2xSubDeserJavaJSON]; (x > 0) != tc.risk {
					t.Errorf("%q: deserialization evidence=%g, want active=%t", tc.value, x, tc.risk)
				}
			}
			if f.Name == "next" {
				count++
			}
		}
		if count != 2 {
			t.Fatalf("lost a field: %d", count)
		}
	}
}

func TestQuotedRecordLegacyProjections(t *testing.T) {
	_, cfg, w := screenWorker(t)
	cfg.Selection = ragel.RegionSelection{MaxK: 16}
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	data := []byte("POST / HTTP/1.1\r\nContent-Type: application/json\r\n\r\n" + `{"record":"{\"@context\":\"https://schema.org\",\"@type\":\"Item\"}"}`)
	var standalone secvec.HTTPMultiVector
	for i, legacy := range []bool{false, true, false} {
		w.SetLegacyJSONStrings(legacy)
		a, err := secvec.EmbedHTTPMultiInto(data, cfg, w)
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			standalone = a.Vector
		} else if a.Vector != standalone {
			t.Fatal("standalone projection changed")
		}
		r, err := d.DetectInto(data, cfg, nil, w)
		if err != nil || r.Incomplete {
			t.Fatal(err, r.Regions.Stats)
		}
		found := false
		for _, f := range r.Regions.Fields {
			if f.Name == "record" {
				found = true
				if x := f.Vector[secvec.Dim2xSubDeserJavaJSON]; (x > 0) != legacy {
					t.Errorf("legacy=%v deserialization evidence=%g", legacy, x)
				}
			}
		}
		if !found {
			t.Fatal("record not ranked")
		}
	}
}
