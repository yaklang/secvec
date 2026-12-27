package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fielddecision"
	"github.com/yaklang/secvec/internal/fieldplan"
	"reflect"
	"strings"
	"testing"
)

type projectionRecorder struct{ rows []projectedField }

func (s *projectionRecorder) acceptField(v projectedField) { s.rows = append(s.rows, v) }

func TestFactProjectionHasNoSource(t *testing.T) {
	var dst projectionRecorder
	p := fieldProjection{dst: &dst}
	origin := fieldOrigin{start: 7, end: 8}
	facts := ragel.TerminalFacts{Forms: fieldplan.ScalarInteger, Rollup: ragel.Rollup{Width: 1, Complete: true}}
	p.consume(origin, facts)
	if p.coverage.incomplete() || len(dst.rows) != 1 || dst.rows[0].origin != origin || dst.rows[0].vector[DimNumericPurity] != 1 {
		t.Fatal("committed numeric facts lost")
	}
	facts.Rollup.Complete = false
	p.consume(origin, facts)
	if !p.coverage.incomplete() || len(dst.rows) != 1 {
		t.Fatal("missing evidence treated as success")
	}
}

func TestFactSessionFieldEvidence(t *testing.T) {
	const request = "POST /?n=12 HTTP/1.1\r\nCookie: n=1; n=%32; z=3\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 5\r\n\r\nq=847"
	const response = "HTTP/1.1 200 OK\r\nSet-Cookie: n=42; Secure\r\nContent-Length: 0\r\n\r\n"
	for _, tc := range []struct {
		kind    ragel.FlowKind
		message string
		values  []string
		control bool
	}{
		{ragel.FlowCookie, "n=1; n=%32; z=3", []string{"1", "2", "3"}, false},
		{ragel.FlowQuery, "n=12&n=%33", []string{"12", "3"}, false},
		{ragel.FlowForm, "n=12&n=%33", []string{"12", "3"}, false},
		{ragel.FlowRequest, request, []string{"12", "1", "2", "3", "847"}, true},
		{ragel.FlowResponse, response, []string{"42"}, true},
		{ragel.FlowPayload, "73", []string{"73"}, false},
	} {
		var session fieldSession
		data := []byte(tc.message)
		run := func(step int) ([]projectedField, projectionCoverage) {
			var out projectionRecorder
			if err := session.start(tc.kind, 17, &out); err != nil {
				t.Fatal(err)
			}
			for at := 0; at < len(data); {
				end := min(len(data), at+step)
				used, err := session.feed(data[at:end], end == len(data))
				if err != nil || used == 0 {
					t.Fatal("lost progress", at, end, err)
				}
				at += used
			}
			return out.rows, session.coverage()
		}
		rows, coverage := run(len(data))
		if !session.cursor.Done() || coverage.incomplete() != tc.control {
			t.Fatal("unexpected state", tc.kind, coverage)
		}
		k := 0
		for _, row := range rows {
			f := row.origin
			switch f.id.Part {
			case ragel.FlowContent, ragel.FlowCookieValue, ragel.FlowQueryValue, ragel.FlowFormValue, ragel.FlowSetCookieValue:
				if k >= len(tc.values) {
					t.Fatal("extra values")
				}
				target := tc.values[k]
				if f.view != ragel.RawView && target != "2" && target != "3" {
					t.Fatal("unexpected transformation")
				}
				raw := tc.message[f.start-17 : f.end-17]
				if f.view == ragel.RawView && raw != target || f.view != ragel.RawView && !strings.HasPrefix(raw, "%3") {
					t.Fatal("wrong raw spelling", f)
				}
				if want := readTerminal([]byte(target)); !want.admitted || row.vector != want.project(false) {
					t.Fatal("vector mismatch", tc.kind, k)
				}
				k++
			}
		}
		if k != len(tc.values) {
			t.Fatal("missing values", k, tc.kind, coverage)
		}
		for _, step := range []int{1, 2, 3, 11, 32} {
			got, c := run(step)
			if c != coverage || !reflect.DeepEqual(got, rows) {
				t.Fatal("segmentation drift", step, tc.kind)
			}
		}
	}
}

func TestFactSessionUnsupportedAndPartial(t *testing.T) {
	var f fieldSession
	var dst projectionRecorder
	if err := f.start(ragel.FlowCookie, 0, &dst); err != nil {
		t.Fatal(err)
	}
	if _, err := f.feed([]byte("n=1; m=%"), false); err != nil {
		t.Fatal(err)
	}
	if !f.coverage().incomplete() || f.coverage().status&ragel.Pending == 0 {
		t.Fatal("unfinished view lost")
	}
	if _, err := f.feed([]byte("zz; x=42"), true); err != nil {
		t.Fatal(err)
	}
	p := f.coverage()
	if !p.incomplete() || p.status&ragel.Recovered == 0 || p.unavailable != 1 || p.projected != 5 {
		t.Fatal(p)
	}
	if err := f.start(ragel.FlowPayload, 0, nil); err == nil {
		t.Fatal("missing projection destination")
	}
}

func TestFactCookieContextIsLocal(t *testing.T) {
	var dst projectionRecorder
	var f fieldSession
	for _, tc := range []struct {
		kind                         ragel.FlowKind
		data                         string
		names, duplicates, fragments int
	}{
		{ragel.FlowCookie, "n=5; n=8; N=5; single; =absent", 3, 1, 2},
		{ragel.FlowRequest, "GET / HTTP/1.1\r\nCookie: n=3\r\nCookie: n=4; N=9\r\n\r\n", 3, 1, 0},
		{ragel.FlowResponse, "HTTP/1.1 204 OK\r\nSet-Cookie: n=5\r\n\r\n", 0, 0, 0},
		{ragel.FlowCookie, "n=7", 1, 0, 0},
	} {
		if err := f.start(tc.kind, 29, &dst); err != nil {
			t.Fatal(err)
		}
		src := []byte(tc.data)
		for i := range src {
			if _, err := f.feed(src[i:i+1], i+1 == len(src)); err != nil {
				t.Fatal(err)
			}
		}
		m := f.consumer.cookies
		if m.names != tc.names || m.duplicates != tc.duplicates || m.fragments != tc.fragments || m.observed || m.unresolved != 0 {
			t.Fatal(tc.kind, m)
		}
	}
}

func TestFactCookiePhraseIntervals(t *testing.T) {
	var out projectionRecorder
	var session fieldSession
	for i, tc := range []struct {
		field   string
		present bool
	}{
		{"ipconfig /all", true},
		{"IpConFiG.ExE	/aLL", true},
		{"ipconfig /label", false},
		{"ipconfig /all extra", false},
		{"script -c 'ipconfig /all' /paper", true},
		{"script -c 'ipconfig /label' /paper", false},
		{"ipconfig /all=notes", false},
	} {
		data := []byte("label=Lake; " + tc.field + "   ; name=June")
		for split := 0; split <= len(data); split++ {
			if err := session.start(ragel.FlowCookie, 13, &out); err != nil {
				t.Fatal(err)
			}
			if _, err := session.feed(data[:split], false); err != nil {
				t.Fatal(err)
			}
			if _, err := session.feed(data[split:], true); err != nil {
				t.Fatal(err)
			}
			state := session.consumer.cookies
			if state.observed != tc.present || state.unresolved != 0 {
				t.Fatalf("case %d split %d matched %v pending %d", i, split, state.observed, state.unresolved)
			}
			out.rows = out.rows[:0]
		}
	}
}

func TestFactArgumentBinding(t *testing.T) {
	var s fieldSession
	var sink projectionRecorder
	for i, tc := range []struct {
		kind                 ragel.FlowKind
		before, value, after string
		want                 int32
		view                 ragel.GrammarView
	}{
		{ragel.FlowPayload, "", "ps aux", "", fielddecision.CommandArgument, ragel.RawView},
		{ragel.FlowForm, "page=", "ps+aux", "&d=5", fielddecision.CommandArgument, ragel.FormView},
		{ragel.FlowCookie, "u=3; k=", "ps%20aux", "; n=4", fielddecision.CommandArgument, ragel.PercentView},
		{ragel.FlowQuery, "book=", "ps%20aux", "&note=ok", fielddecision.CommandArgument, ragel.PercentView},
		{ragel.FlowCookie, "x=", "ps+aux", "", 0, 0},
		{ragel.FlowCookie, "ps aux=", "label", "", 0, 0},
		{ragel.FlowCookie, "x=ps; a=", "aux", "", 0, 0},
		{ragel.FlowRequest, "GET / HTTP/1.1\r\nX-Label: ", "ps aux", "\r\n\r\n", 0, 0},
		{ragel.FlowRequest, "GET / HTTP/1.1\r\nCookie: tag=", "ps%20aux", "\r\n\r\n", fielddecision.CommandArgument, ragel.PercentView},
	} {
		data := []byte(tc.before + tc.value + tc.after)
		for j := 0; j <= len(data); j++ {
			sink.rows = sink.rows[:0]
			if err := s.start(tc.kind, 53, &sink); err != nil {
				t.Fatal(err)
			}
			if _, err := s.feed(data[:j], false); err != nil {
				t.Fatal(err)
			}
			if _, err := s.feed(data[j:], true); err != nil {
				t.Fatal(err)
			}
			v := s.consumer.argument
			lo := 53 + len(tc.before)
			if v.role != tc.want || v.role != 0 && (v.origin.view != tc.view || v.origin.start != lo || v.origin.end != lo+len(tc.value)) {
				t.Fatalf("case %d split %d got %+v", i, j, v)
			}
		}
	}
}
