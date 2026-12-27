//go:build minirehs_regions

package secvec

import (
	"reflect"
	"testing"

	"github.com/yaklang/minirehs/ragel"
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
	visit, commit := w.visit, w.commitPinned
	defer func() { w.visit = visit; w.commitPinned = commit }()
	w.visit = func(i int, raw []byte, sc *ragel.Scratch) {
		if len(raw) == 0 || w.frame.batch.slots[i].name == "user-agent" {
			t.Fatal("cache hit entered raw scanner")
		}
		visit(i, raw, sc)
	}
	n := 0
	w.commitPinned = func(i int) {
		n++
		if f := w.frame.batch.slots[i]; f.loc != LocHeader || f.name != "user-agent" {
			t.Fatal("incorrect ticket owner")
		}
		saved := w.frame.batch.rawSlices
		w.frame.batch.rawSlices = nil
		commit(i)
		w.frame.batch.rawSlices = saved
	}
	after, at, err := d.DetectTraceInto(raw, cfg, nil, w, nil)
	if n != 1 || err != nil || !reflect.DeepEqual(before, after) || !reflect.DeepEqual(bt, at) || w.global != global {
		t.Fatalf("warm commit count %d, err %v", n, err)
	}
}
