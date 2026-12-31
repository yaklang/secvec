//go:build minirehs_regions

package secvec

import (
	"fmt"
	"reflect"
	"testing"

	"github.com/yaklang/secvec/plans"
)

func TestProtocolColumnIsolation(t *testing.T) {
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := DefaultHTTPScreenConfig()
	if err != nil {
		t.Fatal(err)
	}
	var w, ref HTTPRegionWorkspace
	defer w.Close()
	defer ref.Close()
	var got []HTTPProtocolColumn
	w.ObserveProtocolColumns(func(c HTTPProtocolColumn) { got = append(got, c) })
	for _, test := range []struct {
		media, body string
		warm        bool
	}{
		{"text/plain", "AAB", false},
		{"text/plain", "BAA", true},
		{"application/json", "{\"k\":false}", false},
		{"application/json", "{\"k\":false}", true},
		{"text/plain", "X\x01\x01\x7f", false},
		{"text/plain", "X\x01\x01\x7f", true},
	} {
		req := []byte(fmt.Sprintf("POST / HTTP/1.1\r\nAuthorization: Token\r\nCookie: x=hi\r\nContent-Type: %s\r\nContent-Length: %d\r\n\r\n%s", test.media, len(test.body), test.body))
		got = got[:0]
		want, e := d.DetectInto(req, cfg, nil, &ref)
		if e != nil {
			t.Fatal(e)
		}
		observed, e := d.DetectInto(req, cfg, nil, &w)
		if e != nil || !reflect.DeepEqual(observed, want) {
			t.Fatalf("observation affected delivery: %v", e)
		}
		if len(got) != 1 {
			t.Fatalf("commits=%d media=%s", len(got), test.media)
		}
		v := got[0]
		var distinct, ctrl int
		var seen [256]bool
		for _, c := range []byte(test.body) {
			if !seen[c] {
				distinct++
				if c < 32 || c == 127 {
					ctrl++
				}
			}
			seen[c] = true
		}
		if v.Column != plans.EntityColumn || v.Reused != test.warm || v.Bytes != len(test.body) || v.Distinct != distinct || v.Controls != ctrl || v.Start != len(req)-len(test.body) || v.End != len(req) {
			t.Fatalf("wrong summary %#v, want %d/%d reuse %t", v, distinct, ctrl, test.warm)
		}
		clear(req)
	}
	if l, h, n := w.HeaderCacheStats(); l|h|n != 0 {
		t.Fatal("body admitted to header cache")
	}
	w.ObserveProtocolColumns(nil)
	if l, h, n := w.ProtocolColumnStats(); l|h|n != 0 {
		t.Fatal("detached observer retained")
	}
}
