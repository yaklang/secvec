//go:build minirehs_regions && secvec_accuracy_wip

package secvec_tests

import (
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
)

func TestScreenPathProjection(t *testing.T) {
	f, cfg, w := screenWorker(t)
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	for _, seg := range []string{
		"catalog+union+select+15--",
		"catalog+UNION+All+Select+null,+28--+-",
		"items+union+distinct+select+1,2,3--",
		strings.Repeat("p", 400) + "+union+select+null--",
	} {
		raw := []byte("GET /catalog/" + seg + "/end HTTP/1.1\r\n\r\n")
		r, trace, err := d.DetectTraceInto(raw, cfg, nil, w, nil)
		if err != nil || r.Review || !r.Alert || r.Incomplete || r.Evidence.Kind != secvec.HTTPBehaviorSQL || r.Evidence.Track != ragel.TrackRaw ||
			r.Evidence.Location != secvec.LocPath || r.Evidence.Index != 0 || r.Regions.Refocused != 0 || len(trace) != 1 ||
			trace[0].Name != "path.1" || trace[0].FormPlus || trace[0].InferredPlus || trace[0].Bytes != len(seg) ||
			r.Regions.Stats.PayloadBytes != len(seg) || r.Regions.Stats.BatchedFields != 1 {
			t.Fatalf("path projection: evidence=%+v stats=%+v trace=%+v err=%v", r.Evidence, r.Regions.Stats, trace, err)
		}
		old, err := f.FilterInto(raw, cfg, nil, w)
		if err != nil || old.Evidence.Kind != 0 || old.Regions.Stats.InputFields != 0 {
			t.Fatal("changed legacy path selection", err)
		}
		limited := cfg
		limited.Limits.MaxBytes = len(seg) - 1
		gap, err := d.DetectInto(raw, limited, nil, w)
		if err != nil || !gap.Incomplete || !gap.Review && !gap.Alert || gap.Evidence.Kind != 0 || gap.Regions.Stats.Issues&secvec.HTTPPayloadLimit == 0 {
			t.Fatal("unadmitted path counted as covered", err)
		}
	}
	for _, target := range []string{
		"/docs/C++/books", "/photos/red+fox+field", "/tour/european+union+all+seasons",
		"/shop/reunion+all+select+null--", "/shop/x+union+all+select+null",
		"/shop/x+union+all/select+null--", "/shop/x+union+all+select+null--normal",
		"/shop/x+union+select+12,+--", "/shop/x+union+select+12+14--",
		"/shop/x+union+select+12.14--", "/shop/x+union+select+nullvalue--",
	} {
		r, err := d.DetectInto([]byte("GET "+target+" HTTP/1.1\r\n\r\n"), cfg, nil, w)
		if err != nil || r.Evidence.Kind == secvec.HTTPBehaviorSQL {
			t.Errorf("unverified path evidence for %q: %+v %v", target, r.Evidence, err)
		}
	}
}

func TestPathProjectionSelectionAndOmission(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	// The path witness has no legacy union chain. It must survive an
	// unrelated value taking the one available slot.
	cfg.Selection = ragel.RegionSelection{MaxK: 1}
	raw := []byte("GET /42/catalog+union+all+select+null--?q=onload%3Dtest HTTP/1.1\r\n\r\n")
	r, fields, err := d.DetectTraceInto(raw, cfg, nil, w, nil)
	if err != nil || len(fields) != 3 || fields[1].Rank != 0 || fields[1].Location != secvec.LocPath ||
		r.Evidence.Kind != secvec.HTTPBehaviorSQL || r.Evidence.Index != 1 || !r.Alert || r.Review || r.Regions.Refocused != 0 {
		t.Fatalf("lost path evidence %+v trace=%v err=%v", r.Evidence, fields, err)
	}
	cfg.Limits.MaxRegions = 1
	r, fields, err = d.DetectTraceInto(raw, cfg, nil, w, fields)
	if err != nil || len(fields) != 1 || !r.Incomplete || !r.Review && !r.Alert ||
		r.Evidence.Kind != 0 || r.Regions.Stats.OmittedFields != 2 || r.Regions.Stats.Issues&secvec.HTTPFieldLimit == 0 {
		t.Fatalf("omitted field used or unreported %+v stats=%v err=%v", r.Evidence, r.Regions.Stats, err)
	}
}
