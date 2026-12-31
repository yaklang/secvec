package secvec

import (
	"strconv"
	"strings"
	"testing"
	"unsafe"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
)

// The start-row reader may have already consumed a prefix. Next resumes
// it and delivers each directory and leaf exactly once. The reference is
// the path-only stream, with no request-row parsing.
type argumentPathEvents struct {
	facts    ragel.PathFacts
	segments []ragel.PathSegment
}

func argumentContractPath(t testing.TB, raw []byte, prefix *ragel.PathBatch) (out argumentPathEvents) {
	t.Helper()
	var stream ragel.PathReader
	if prefix == nil {
		if err := stream.Reset(plans.RequestPath(), 0); err != nil {
			t.Fatal(err)
		}
	}
	offset := 0
	for {
		var item ragel.PathSegment
		var ok bool
		var err error
		if prefix != nil {
			ok, err = prefix.Next(raw, &item)
			out.facts = prefix.Facts()
		} else {
			var n int
			n, ok, err = stream.Next(raw[offset:], true, &item)
			offset += n
			out.facts = stream.Facts()
		}
		if err != nil {
			t.Fatal(err)
		}
		if !ok {
			break
		}
		if item.Start < 0 || item.End <= item.Start || item.End > len(raw) || len(out.segments) > 0 && item.Start <= out.segments[len(out.segments)-1].End {
			t.Fatalf("invalid path event %+v", item)
		}
		out.segments = append(out.segments, item)
		if !item.More {
			break
		}
	}
	if out.facts.Bytes != len(raw) || prefix == nil && (offset != len(raw) || stream.Status() != 0) {
		t.Fatalf("uncommitted path: %d/%d", out.facts.Bytes, len(raw))
	}
	return
}

// Rendering uses only spans already selected by the route projection.
// The resulting bytes serve as an independent endpoint expectation.
func argumentExpectedRoute(t testing.TB, row plans.StartLine, raw []byte, events argumentPathEvents, screen bool) (string, HTTPRouteProjection, []string, []HTTPFieldSpan) {
	t.Helper()
	var p HTTPRouteProjection
	var out strings.Builder
	var names []string
	var spans []HTTPFieldSpan
	out.WriteString(row.Method)
	out.WriteByte(' ')
	for _, e := range events.segments {
		part, ok := p.Commit(e, len(raw), screen)
		if !ok {
			continue
		}
		out.WriteByte('/')
		if part.Replacement != "" {
			out.WriteString(part.Replacement)
		} else {
			value := string(raw[part.Span.Start:part.Span.End])
			if part.Fold {
				value = strings.ToLower(value)
			}
			out.WriteString(value)
		}
		if part.Field {
			names = append(names, "path."+strconv.Itoa(part.Index))
			spans = append(spans, HTTPFieldSpan{Start: row.PathStart + part.Span.Start, End: row.PathStart + part.Span.End})
		}
	}
	if p.Depth == 0 {
		out.WriteByte('/')
	}
	return out.String(), p, names, spans
}

func argumentContractRequest(t testing.TB, wire []byte, screen bool) (*httpFlowScratch, FlowDissection) {
	t.Helper()
	var sc httpFlowScratch
	if screen {
		sc.batch.regions = &httpRegionBudget{screen: true, maxFields: 1024, maxBytes: 1 << 20, decodeBytes: 1 << 20}
	}
	var fd FlowDissection
	// This lifetime is bounded by the test fixture, so verify borrowed spellings, including their addresses.
	dissectHTTP(wire, nil, FlowMeta{}, unsafe.String(unsafe.SliceData(wire), len(wire)), &fd, &sc, nil, true)
	if !sc.session.Coverage().Done {
		t.Fatal("uncommitted HTTP request")
	}
	return &sc, fd
}

// These expectations are independent of the request dissection. In
// particular the ordinal counts internal empty positions, and an embedded
// target consumes the suffix even when it contains several separators.
func TestArgumentContractRouteFacts(t *testing.T) {
	for _, tc := range []struct {
		path, endpoint, fields string
		depth, dynamic         int
		screen                 bool
	}{
		{"/", "GET /", "", 0, 0, false},
		{"//files//tmp/123/", "GET /files/tmp/{int}", "path.3", 3, 1, false},
		{"/ABC+/C++/C++Book/1000", "GET /abc+/c++/c++book/{int}", "path.3", 4, 1, false},
		{"/ABC+/C++/C++Book/1000", "GET /abc+/c++/c++book/{int}", "path.1,path.2,path.3", 4, 1, true},
		{"/aa/使用+手册+语言/42/0ff1100ccaffee00", "GET /aa/使用+手册+语言/{int}/{hex}", "path.1,path.2,path.3", 4, 2, true},
		{"/fs/https%3a//example.invalid/red+blue+green", "GET /fs/{suspect}", "path.1", 2, 1, true},
	} {
		data := []byte(tc.path)
		events := argumentContractPath(t, data, nil)
		endpoint, p, names, spans := argumentExpectedRoute(t, plans.StartLine{Method: "GET"}, data, events, tc.screen)
		if endpoint != tc.endpoint || strings.Join(names, ",") != tc.fields || len(spans) != p.Fields || p.Depth != tc.depth || p.Dynamic != tc.dynamic || !p.Complete(events.facts, len(data)) {
			t.Errorf("%q screen=%t endpoint=%q fields=%v projection=%+v", tc.path, tc.screen, endpoint, names, p)
		}
		var empty HTTPRouteProjection
		if empty.Complete(events.facts, len(data)) != (tc.depth == 0) {
			t.Errorf("%q accepted a missing event sequence", tc.path)
		}
		if len(events.segments) > 2 {
			var gap HTTPRouteProjection
			for i, e := range events.segments {
				if i != 1 {
					gap.Commit(e, len(data), tc.screen)
				}
			}
			if gap.Complete(events.facts, len(data)) {
				t.Errorf("%q accepted a missing middle segment", tc.path)
			}
		}
		if len(events.segments) > 1 {
			var incomplete HTTPRouteProjection
			for _, e := range events.segments[1:] {
				incomplete.Commit(e, len(data), tc.screen)
			}
			if incomplete.Complete(events.facts, len(data)) {
				t.Errorf("%q accepted a missing initial segment", tc.path)
			}
		}
	}
}
