//go:build minirehs_regions

package secvec

import (
	"github.com/yaklang/secvec/plans"
	"reflect"
	"testing"
)

func TestCommittedHeaderSkipsInput(t *testing.T) {
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	_, cfg, w := screenWorker(t)
	if err = w.SetUserAgentCache(1); err != nil {
		t.Fatal(err)
	}
	raw := []byte("GET /notes?colour=blue.town&height=25 HTTP/1.1\r\nHost: example.invalid\r\nUser-Agent: Paper/1.0 (Example Desktop) Print/4.2\r\n\r\n")
	before, bt, err := d.DetectTraceInto(raw, cfg, nil, w, nil)
	if err != nil {
		t.Fatal(err)
	}
	global := w.global
	commit := w.emitFn
	defer func() { w.emitFn = commit }()
	n := 0
	w.emitFn = func(r *FieldResult) {
		if r.Identity.Part != plans.FlowHeaderValue || r.Identity.Property.Role != plans.HeaderUserAgent {
			commit(r)
			return
		}
		n++
		if r.Identity.Parent != w.emitSt.pendingHeaderPar || plans.RequestHeaderPlan().Name(r.Identity.Property.ID) != "user-agent" {
			t.Fatal("incorrect ticket owner")
		}
		saved := append([]httpParamRef(nil), w.frame.batch.slots...)
		clear(w.frame.batch.slots)
		if _, ok := r.Vector(); !ok {
			t.Fatal("missing header projection")
		}
		commit(r)
		copy(w.frame.batch.slots, saved)
	}
	after, at, err := d.DetectTraceInto(raw, cfg, nil, w, nil)
	if n != 1 || err != nil || !reflect.DeepEqual(before, after) || !reflect.DeepEqual(bt, at) || w.global != global {
		t.Fatalf("warm commit count %d, err %v", n, err)
	}
}
