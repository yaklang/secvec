//go:build minirehs_regions

package secvec

import (
	"github.com/yaklang/secvec/plans"
	"strconv"
	"testing"
)

func screenBody(t *testing.T, cfg HTTPMultiConfig, w *HTTPRegionWorkspace, headers string, body []byte, want HTTPScanIssue) HTTPDetection {
	t.Helper()
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	raw := append([]byte("POST /check HTTP/1.1\r\n"+headers+"\r\n"), body...)
	r, err := d.DetectInto(raw, cfg, nil, w)
	if err != nil || r.Regions.CoverageIssues() != want || r.Incomplete != (want != 0) || r.Regions.Stats.Incomplete != (want&^HTTPSelectionLimit != 0) ||
		r.Incomplete && (!r.Alert && !r.Review || r.Resolution != 0) || r.Alert && r.Review || r.Regions.Refocused != 0 {
		t.Fatalf("header %q bytes=%d want=%x issues=%x alert=%t review=%t incomplete=%t err=%v", headers, len(body), want, r.Regions.CoverageIssues(), r.Alert, r.Review, r.Incomplete, err)
	}
	return r
}

func FuzzHTTPRecordReserve(f *testing.F) {
	f.Add([]byte("first=one+two&second=three&last=four"), uint8(9), true)
	f.Add([]byte(`{"a":["red","orange","yellow"],"key":"ab%20cd"}`), uint8(8), false)
	f.Add([]byte(`{"b":"oversized","b":"x","bad":`), uint8(3), false)
	f.Fuzz(func(t *testing.T, body []byte, size uint8, form bool) {
		if len(body) == 0 || len(body) > 4096 {
			return
		}
		n := int(size) + 1
		const upper = 512
		ct := "application/json"
		if form {
			ct = "application/x-www-form-urlencoded"
		}
		r := httpRegionBudget{screen: true, recordReserve: true, maxFields: 32, maxBytes: n, decodeBytes: n, bulkLimit: upper}
		pb := httpParamBatch{regions: &r, views: &httpParamViews{}}
		pb.init()
		collectBudgetedBody(t, &pb, ct, body)
		var sum int
		for _, slot := range pb.slots {
			field := slot.value
			if len(field) > n {
				t.Fatal("aggregate budget expanded an individual field")
			}
			sum += len(field)
		}
		if sum != r.used || sum > r.maxBytes || r.maxBytes > upper || len(body) > upper && r.maxBytes != n ||
			r.decodeBytes != n || len(pb.slots) > r.maxFields || len(pb.views.fields) != len(pb.slots) ||
			pb.stats.Incomplete != (pb.stats.Issues != 0) || pb.stats.OmittedFields > 0 && !pb.stats.Incomplete {
			t.Fatal("record admission accounting", r.used, sum, len(pb.slots), pb.stats)
		}
	})
}

// Exercise the live flow plan without the model so the accounting check
// also covers explicitly empty values and incomplete input.
func collectBudgetedBody(t *testing.T, b *httpParamBatch, media string, body []byte) {
	head := "POST / HTTP/1.1\r\nContent-Type: " + media + "\r\nContent-Length: " + strconv.Itoa(len(body)) + "\r\n\r\n"
	b.regions.reserveBody(len(body), true)
	var fs FieldSession
	if err := fs.ResetHTTP(plans.FlowRequest, 0, func(f FieldResult) {
		switch f.Identity.Part {
		case plans.FlowFormName, plans.FlowFormValue, plans.FlowJSONName, plans.FlowJSONString, plans.FlowJSONLiteral, plans.FlowOpaque, plans.FlowBody:
			start, end := f.Facts.RawStart-len(head), f.Facts.RawEnd-len(head)
			if start < 0 || end < start || end > len(body) {
				t.Fatalf("invalid committed range %d..%d", start, end)
			}
			b.addBytes(LocBody, "", string(body[start:end]), body[start:end])
		}
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := fs.Feed([]byte(head), false); err != nil {
		t.Fatal(err)
	}
	if _, err := fs.Feed(body, true); err != nil {
		t.Fatal(err)
	}
}
