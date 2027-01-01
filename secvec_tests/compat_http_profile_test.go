//go:build minirehs_regions && secvec_accuracy_wip

package secvec_tests

import (
	"reflect"
	"testing"

	"github.com/yaklang/secvec"
)

func TestProfileObservationUsesByteBudget(t *testing.T) {
	_, cfg, w := screenWorker(t)
	cfg.Limits.MaxBytes, cfg.MaxDecodeBytes = 512, 512
	b, err := secvec.NewHTTPProfileBuilder(4, 12, 2)
	if err != nil {
		t.Fatal(err)
	}
	const prefix = "POST /items HTTP/1.1\r\nContent-Type: application/json\r\n\r\n"
	const part = "abcdefghijklmnopqrstuvwx"
	body := []byte(prefix + `{"one":"` + part + `","two":"` + part + `"}`)
	if err := w.SetStandardByteLimit(32); err != nil {
		t.Fatal(err)
	}
	if err := b.ObserveTrusted(body, cfg, w); err == nil || b.Stats().Routes != 0 {
		t.Fatal("partial record entered the profile")
	}
	if err := w.SetByteBudget(secvec.HTTPByteBudget{StandardBytes: 32, RecordReserve: true}); err != nil {
		t.Fatal(err)
	}
	if err := b.ObserveTrusted([]byte(prefix+`{"large":"`+part+part+`"}`), cfg, w); err == nil || b.Stats().Routes != 0 {
		t.Fatal("oversized field entered the profile")
	}
	if err := b.ObserveTrusted(body, cfg, w); err != nil || b.Stats().Fields != 2 {
		t.Fatal("record not observed in full", err, b.Stats().Fields)
	}
}

func TestAuditClosedService(t *testing.T) {
	if _, err := (*secvec.HTTPProfile)(nil).AuditClosedService(); err == nil {
		t.Fatal("missing trusted profile")
	}
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	_, cfg, w := screenWorker(t)
	b, err := secvec.NewHTTPProfileBuilder(4, 12, 2)
	if err != nil {
		t.Fatal(err)
	}
	const get = "GET /items?id=5 HTTP/1.1\r\n\r\n"
	for i := 0; i < 2; i++ {
		if err := b.ObserveTrusted([]byte(get), cfg, w); err != nil {
			t.Fatal(err)
		}
	}
	p, err := b.Freeze()
	if err != nil {
		t.Fatal(err)
	}
	audit, err := p.AuditClosedService()
	if err != nil {
		t.Fatal(err)
	}
	closed, err := audit.ClosedService()
	if err != nil || closed.Stats().SeparatePolicy || p.Stats().Closed || !audit.Stats().SeparatePolicy {
		t.Fatal("profiles must be independent")
	}
	var ref, policy secvec.HTTPRegionWorkspace
	defer ref.Close()
	defer policy.Close()
	for _, tc := range []struct {
		wire             string
		violation, alert bool
	}{
		{get, false, false},
		{"GET /new-page HTTP/1.1\r\n\r\n", true, false},
		{"GET /items?id=12&order=date HTTP/1.1\r\n\r\n", true, false},
		{"GET /new-page?url=events.oastify.com HTTP/1.1\r\n\r\n", true, true},
		{"POST /other HTTP/1.1\r\nContent-Type: application/json\r\n\r\n{", false, false},
		{get, false, false},
	} {
		raw := []byte(tc.wire)
		independent, err := d.DetectInto(raw, cfg, nil, &ref)
		if err != nil {
			t.Fatal(err)
		}
		fast, err := d.DetectInto(raw, cfg, closed, &policy)
		if err != nil {
			t.Fatal(err)
		}
		combined, err := d.DetectInto(raw, cfg, audit, w)
		if err != nil {
			t.Fatal(err)
		}
		if combined.PolicyViolation != fast.PolicyViolation || (combined.PolicyViolation != 0) != tc.violation || tc.violation && !fast.Alert || combined.Alert != tc.alert {
			t.Errorf("%q got policy %d, fast %d, alert %t", tc.wire, combined.PolicyViolation, fast.PolicyViolation, combined.Alert)
		}
		// Includes evidence, the complete scan accounting, tree counts, and
		// unresolved review. No second scan may hide behind the audit mode.
		combined.PolicyViolation = 0
		if !reflect.DeepEqual(combined, independent) {
			t.Errorf("independent decision changed for %q", tc.wire)
		}
	}
}
