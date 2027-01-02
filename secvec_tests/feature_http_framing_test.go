//go:build minirehs_regions

package secvec_tests

import (
	"fmt"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	sv "github.com/yaklang/secvec"
	"github.com/yaklang/secvec/plans"
)

// The text feature plan for a header must also carry the protocol's selector
// words. A neighboring value, parameter, or a previous message has no vote.
func TestFieldSessionMediaSubscription(t *testing.T) {
	var session sv.FieldSession
	const form = "name=blue"
	const object = "{\"name\":\"blue\"}"
	for _, tc := range []struct {
		name, head, body string
		part             ragel.FlowPart
	}{
		{"form", "Content-Type: application/x-www-form-urlencoded", form, plans.FlowFormValue},
		{"json", "Content-Type: application/json", object, plans.FlowJSONString},
		{"case-parameter", "content-type: APPLICATION/JSON; charset=UTF-8", object, plans.FlowJSONString},
		{"suffix", "Content-Type: application/vnd.example+json", object, plans.FlowJSONString},
		{"neighbor", "X-Format: application/json", object, 0},
		{"parameter", "Content-Type: text/plain; label=application/json", object, 0},
		{"ambiguous", "Content-Type: application/json\r\nContent-Type: text/plain", object, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			msg := []byte(fmt.Sprintf("POST /colors HTTP/1.1\r\n%s\r\nContent-Length: %d\r\n\r\n%s", tc.head, len(tc.body), tc.body))
			for cut := 0; cut < len(msg); cut++ {
				var found int
				err := session.ResetHTTP(plans.FlowRequest, 0, func(r sv.FieldResult) {
					switch r.Identity.Part {
					case plans.FlowJSONString, plans.FlowFormValue:
						start, end := r.Facts.RawStart, r.Facts.RawEnd
						if r.Identity.Part != tc.part || end-start != 4 || int(end) > len(msg) || string(msg[start:end]) != "blue" {
							t.Fatalf("cut %d unexpected part %d span [%d,%d)", cut, r.Identity.Part, start, end)
						}
						found++
					}
				})
				if err != nil {
					t.Fatal(err)
				}
				if cut > 0 {
					if n, err := session.Feed(msg[:cut], false); err != nil || n != cut {
						t.Fatalf("cut %d prefix n=%d err=%v", cut, n, err)
					}
				}
				if n, err := session.Feed(msg[cut:], true); err != nil || n != len(msg)-cut {
					t.Fatalf("cut %d suffix n=%d err=%v", cut, n, err)
				}
				if (tc.part != 0 && found != 1) || (tc.part == 0 && found != 0) {
					t.Fatalf("cut %d got %d child values for part %d", cut, found, tc.part)
				}
			}
		})
	}
}

// One entry per admitted field is required before looking up selected ranks.
// Two equal values must retain their own physical occurrences.
func TestCommittedHTTPFieldTrace(t *testing.T) {
	d, err := sv.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := sv.DefaultHTTPScreenConfig()
	if err != nil {
		t.Fatal(err)
	}
	cfg.Selection.MinK, cfg.Selection.MaxK = 8, 16
	var w sv.HTTPRegionWorkspace
	defer w.Close()
	req := []byte("GET /colors?q=blue&q=blue HTTP/1.1\r\nHost: shop.example\r\nCookie: shape=round\r\n\r\n")
	var trace []sv.HTTPFieldTrace
	var spans []sv.HTTPFieldSpan
	for run := 0; run < 2; run++ {
		var r sv.HTTPDetection
		r, trace, spans, err = d.DetectSpanTraceInto(req, cfg, nil, &w, trace, spans)
		if err != nil || len(trace) != r.Regions.Stats.InputFields || len(trace) != len(spans) || len(trace) == 0 {
			t.Fatalf("run %d: trace=%d spans=%d fields=%d err=%v", run, len(trace), len(spans), r.Regions.Stats.InputFields, err)
		}
		n := 0
		last := -1
		for i, x := range trace {
			if x.Location == sv.LocQuery && x.Component == "value" && x.Name == "q" {
				span := spans[i]
				if span.Start <= last || span.End-span.Start != 4 || string(req[span.Start:span.End]) != "blue" || x.Occurrence != n {
					t.Fatalf("query %d wrong span or occurrence", n)
				}
				n++
				last = span.Start
			}
		}
		if n != 2 {
			t.Fatalf("got %d query values", n)
		}
		for j, x := range r.Regions.Fields {
			if trace[x.Index].Rank != j+1 || trace[x.Index].RankScore != x.Rank {
				t.Fatalf("rank %d lost its admitted field", j)
			}
		}
	}
}

func TestCommittedScopeOwnership(t *testing.T) {
	var ss sv.FieldSession
	for _, tc := range []struct {
		body string
		keys []string
	}{
		{"{\"size\":[10,{\"name\":\"sky\"},[12],13],\"next\":true}", []string{"size", "name", "size", "size", "next"}},
		{"[\"one\",2]", []string{"", ""}},
		{"{\"a\":{\"id\":1},\"b\":{\"id\":2},\"c\":\"\"}", []string{"id", "id", "c"}},
	} {
		req := []byte(fmt.Sprintf("POST /edit HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", len(tc.body), tc.body))
		for cut := 0; cut < len(req); cut++ {
			owners := map[int]string{}
			i := 0
			err := ss.ResetHTTP(plans.FlowRequest, 0, func(r sv.FieldResult) {
				id := r.Identity
				switch id.Part {
				case plans.FlowJSONName:
					owners[id.Ordinal] = string(req[r.Facts.RawStart:r.Facts.RawEnd])
				case plans.FlowJSONLiteral, plans.FlowJSONString:
					if i >= len(tc.keys) || owners[id.Parent] != tc.keys[i] {
						t.Fatalf("cut %d leaf %d mismatched physical owner", cut, i)
					}
					i++
				}
			})
			if err != nil {
				t.Fatal(err)
			}
			if cut > 0 {
				if _, err = ss.Feed(req[:cut], false); err != nil {
					t.Fatal(err)
				}
			}
			if _, err = ss.Feed(req[cut:], true); err != nil || i != len(tc.keys) {
				t.Fatalf("cut %d values=%d, err=%v", cut, i, err)
			}
		}
		d := sv.DissectHTTP(req, nil, sv.FlowMeta{})
		i := 0
		for _, p := range d.Params {
			if p.Location != sv.LocBody {
				continue
			}
			if i >= len(tc.keys) || p.Name != tc.keys[i] {
				t.Fatalf("dissection lost leaf %d", i)
			}
			i++
		}
		if i != len(tc.keys) {
			t.Fatalf("dissection leaves=%d want=%d", i, len(tc.keys))
		}
	}
}
