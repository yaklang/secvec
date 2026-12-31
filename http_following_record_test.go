//go:build minirehs_regions

package secvec

import (
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
)

func TestCommittedRecordBoundaryProof(t *testing.T) {
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := DefaultHTTPScreenConfig()
	if err != nil {
		t.Fatal(err)
	}
	w := new(HTTPRegionWorkspace)
	defer w.Close()
	var s FieldSession
	const first = "POST /notes HTTP/1.1\r\nHost: a.invalid\r\n"
	const line = "GET /docs HTTP/1.1\r\n"
	const short = "Content-Length: 2\r\n\r\nok"
	for k, tc := range []struct {
		prefix, tail  string
		extra, inside bool
	}{
		{short, line + "\r\n", true, false},
		{short, "notes: " + line, false, false},
		{short, "GET /docs", false, false},
		{"Content-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", line, true, true},
		{"Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n", line, true, false},
		{short, "", false, false},
		{"Content-Type: text/plain\r\n\r\n", line, false, false},
	} {
		header := first + tc.prefix
		msg := header + tc.tail
		out, err := d.DetectResultInto([]byte(msg), cfg, nil, w, HTTPInputComplete)
		if err != nil {
			t.Fatal(err)
		}
		if tc.extra {
			if !out.Alert || out.Evidence.Start != len(header) || out.Evidence.End != len(header)+len(line) || !out.ProtocolAnomaly {
				t.Fatalf("case %d: alert=%t span=%d..%d", k, out.Alert, out.Evidence.Start, out.Evidence.End)
			}
		} else if out.Family == ClassCRLF || out.Alert {
			t.Fatalf("case %d unexpected alert=%t family=%s", k, out.Alert, out.Family)
		}
		for split := 0; split <= len(msg); split++ {
			var record ragel.LeadingFacts
			base := 0
			if err := s.ResetHTTP(plans.FlowRequest, 11, func(f FieldResult) {
				if f.Signals.Record.Examined > 0 {
					base = f.Facts.RawStart
					record = f.Signals.Record
				}
			}); err != nil {
				t.Fatal(err)
			}
			src := []byte(msg)
			if _, err = s.FeedIsolated(src[:split], false); err != nil {
				t.Fatal(err)
			}
			clear(src[:split])
			if _, err = s.FeedIsolated(src[split:], true); err != nil {
				t.Fatal(err)
			}
			clear(src[split:])
			rest := s.Remainder()
			if tc.inside {
				if rest.Bytes != 0 || record.Examined != record.End {
					t.Fatalf("overlapping production: %+v", rest)
				}
			} else {
				if record.Examined != 0 {
					t.Fatal("unexpected activation")
				}
				record = rest.Leading
				base = rest.Start
			}
			if (record.Classes != 0) != tc.extra || tc.extra && (record.Start+base != len(header)+11 || record.End+base != len(header)+len(line)+11) {
				t.Fatalf("case %d split=%d offset=%d proof=%+v", k, split, base, record)
			}
		}
	}
}
