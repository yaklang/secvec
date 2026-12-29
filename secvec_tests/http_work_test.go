//go:build minirehs_regions && minirehs_observe

package secvec_tests

import (
	"github.com/yaklang/minirehs/ragel"
	sv "github.com/yaklang/secvec"
	"testing"
)

func TestHTTPWorkOwnership(t *testing.T) {
	d, err := sv.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := sv.DefaultHTTPScreenConfig()
	if err != nil {
		t.Fatal(err)
	}
	msgs := []string{
		"GET /report?q=water%20bottle&n=100&n=101 HTTP/1.1\r\nHost: unit.invalid\r\nOrigin: https://unit.invalid\r\nCookie: a=42; b=42; c=tea\r\n\r\n",
		"POST / HTTP/1.1\r\nHost: unit.invalid\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 13\r\n\r\na=b+c&z=%41&v",
		"POST / HTTP/1.1\r\nHost: unit.invalid\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n9\r\n{\"a\":\"b\"}\r\n0\r\n\r\n",
		"GET /?a=one%&b=two&c=three HTTP/1.1\r\nHost: unit.invalid\r\nCookie: bare; empty=; p=q\r\n\r\n",
	}
	var w sv.HTTPRegionWorkspace
	defer w.Close()
	var m sv.HTTPWork
	for _, dense := range []bool{false, true} {
		cfg.DisableSparseActive = dense
		m.Reset()
		if m.Reads.Messages != 0 || len(m.Counters) != 0 {
			t.Fatal("uncleared aggregate")
		}
		if !w.ObserveWork(&m) {
			t.Fatal("enable")
		}
		var n uint64
		for _, s := range msgs {
			n += uint64(len(s))
			if _, err := d.DetectInto([]byte(s), cfg, nil, &w); err != nil {
				t.Fatal(err)
			}
		}
		if m.Reads.Messages != uint64(len(msgs)) || m.Counters["message"].Bytes != n || m.Counters["unbound-event"].Calls != 0 || m.Counters["span-mismatch"].Calls != 0 || m.Counters["observer-unavailable"].Calls != 0 {
			t.Fatalf("accounting %v", m.Counters)
		}
		var sum ragel.WorkCount
		for _, role := range m.Locations {
			sum.Calls += role["field"].Calls
			sum.Bytes += role["field"].Bytes
		}
		if sum != m.Counters["field"] || sum.Calls == 0 {
			t.Fatalf("physical %v / %v", sum, m.Counters["field"])
		}
		for _, role := range []sv.ParamLocation{sv.LocCookie, sv.LocQuery, sv.LocBody} {
			if m.Locations[role]["framed-value"].Calls == 0 {
				t.Fatalf("missing %s", role)
			}
		}
		var paths ragel.WorkCount
		for _, name := range []string{"field-ticket", "field-received", "field-remaining"} {
			paths.Calls += m.Counters[name].Calls
			paths.Bytes += m.Counters[name].Bytes
		}
		if paths != sum || m.Counters["field-received"].Calls == 0 {
			t.Fatalf("unclassified fields %v / %v", paths, sum)
		}
		if !w.ObserveWork(nil) {
			t.Fatal("detach")
		}
		before := m.Reads
		if _, err := d.DetectInto([]byte(msgs[0]), cfg, nil, &w); err != nil {
			t.Fatal(err)
		}
		if before != m.Reads || m.Counters["message"].Bytes != n {
			t.Fatal("observer survived detach")
		}
	}
	m.Reset()
	m.MessageLimit = 1
	w.ObserveWork(&m)
	if _, err := d.DetectInto([]byte(msgs[0]), cfg, nil, &w); err != nil {
		t.Fatal(err)
	}
	if m.Reads.Dropped.Calls == 0 || m.Reads.Verified() {
		t.Fatalf("partial ledger declared complete %+v", m.Reads)
	}
}
