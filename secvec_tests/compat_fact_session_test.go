package secvec_tests

import (
	"reflect"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
	"github.com/yaklang/secvec/internal/fielddecision"
	"github.com/yaklang/secvec/internal/fieldplan"
	"github.com/yaklang/secvec/plans"
)

func TestFactSessionFieldEvidence(t *testing.T) {
	const request = "POST /?n=12 HTTP/1.1\r\nCookie: n=1; n=%32; z=3\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 5\r\n\r\nq=847"
	const response = "HTTP/1.1 200 OK\r\nSet-Cookie: n=42; Secure\r\nContent-Length: 0\r\n\r\n"
	for _, tc := range []struct {
		kind    ragel.FlowKind
		message string
		values  []string
		control bool
	}{
		{plans.FlowCookie, "n=1; n=%32; z=3", []string{"1", "2", "3"}, false},
		{plans.FlowQuery, "n=12&n=%33", []string{"12", "3"}, false},
		{plans.FlowForm, "n=12&n=%33", []string{"12", "3"}, false},
		{plans.FlowRequest, request, []string{"12", "1", "2", "3", "847"}, true},
		{plans.FlowResponse, response, []string{"42"}, true},
		{plans.FlowPayload, "73", []string{"73"}, false},
	} {
		var session secvec.FieldSession
		data := []byte(tc.message)
		run := func(step int) ([]secvec.FieldResult, secvec.FieldCoverage) {
			var out []secvec.FieldResult
			if err := session.Reset(tc.kind, 17, func(r secvec.FieldResult) { out = append(out, r) }); err != nil {
				t.Fatal(err)
			}
			for at := 0; at < len(data); {
				end := min(len(data), at+step)
				used, err := session.Feed(data[at:end], end == len(data))
				if err != nil || used == 0 {
					t.Fatal("lost progress", at, end, err)
				}
				at += used
			}
			return out, session.Coverage()
		}
		rows, coverage := run(len(data))
		if !session.Coverage().Done || coverage.Incomplete() != tc.control {
			t.Fatal("unexpected state", tc.kind, coverage)
		}
		k := 0
		for _, row := range rows {
			f := row.Facts
			switch row.Identity.Part {
			case ragel.FlowContent, plans.FlowCookieValue, plans.FlowQueryValue, plans.FlowFormValue, plans.FlowSetCookieValue:
				if k >= len(tc.values) {
					t.Fatal("extra values")
				}
				target := tc.values[k]
				if row.View != ragel.RawView && target != "2" && target != "3" {
					t.Fatal("unexpected transformation")
				}
				raw := tc.message[f.RawStart-17 : f.RawEnd-17]
				if row.View == ragel.RawView && raw != target || row.View != ragel.RawView && !strings.HasPrefix(raw, "%3") {
					t.Fatal("wrong raw spelling", f)
				}
				terminal, committed := fieldplan.Standalone().ProjectTerminal(ragel.FlowContent, []byte(target))
				want, admitted := secvec.ProjectTerminal(terminal)
				v, ok := row.Vector()
				if !committed || !admitted || !ok || v != want {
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
	var f secvec.FieldSession

	if err := f.Reset(plans.FlowCookie, 0, func(secvec.FieldResult) {}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Feed([]byte("n=1; m=%"), false); err != nil {
		t.Fatal(err)
	}
	if !f.Coverage().Incomplete() || f.Coverage().Status&ragel.Pending == 0 {
		t.Fatal("unfinished view lost")
	}
	if _, err := f.Feed([]byte("zz; x=42"), true); err != nil {
		t.Fatal(err)
	}
	p := f.Coverage()
	if !p.Incomplete() || p.Status&ragel.Recovered == 0 || p.Unavailable != 1 || p.Projected != 5 {
		t.Fatal(p)
	}
	if err := f.Reset(plans.FlowPayload, 0, nil); err == nil {
		t.Fatal("missing projection destination")
	}
}

func TestFactCookieContextIsLocal(t *testing.T) {

	var f secvec.FieldSession
	for _, tc := range []struct {
		kind                         ragel.FlowKind
		data                         string
		names, duplicates, fragments int
	}{
		{plans.FlowCookie, "n=5; n=8; N=5; single; =absent", 3, 1, 2},
		{plans.FlowRequest, "GET / HTTP/1.1\r\nCookie: n=3\r\nCookie: n=4; N=9\r\n\r\n", 3, 1, 0},
		{plans.FlowResponse, "HTTP/1.1 204 OK\r\nSet-Cookie: n=5\r\n\r\n", 0, 0, 0},
		{plans.FlowCookie, "n=7", 1, 0, 0},
	} {
		if err := f.Reset(tc.kind, 29, func(secvec.FieldResult) {}); err != nil {
			t.Fatal(err)
		}
		src := []byte(tc.data)
		for i := range src {
			if _, err := f.Feed(src[i:i+1], i+1 == len(src)); err != nil {
				t.Fatal(err)
			}
		}
		m := f.Context().Cookies
		if m.Names != tc.names || m.Duplicates != tc.duplicates || m.Fragments != tc.fragments || m.Observed || m.Unresolved != 0 {
			t.Fatal(tc.kind, m)
		}
	}
}

func TestFactCookiePhraseIntervals(t *testing.T) {

	var session secvec.FieldSession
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
			if err := session.Reset(plans.FlowCookie, 13, func(secvec.FieldResult) {}); err != nil {
				t.Fatal(err)
			}
			if _, err := session.Feed(data[:split], false); err != nil {
				t.Fatal(err)
			}
			if _, err := session.Feed(data[split:], true); err != nil {
				t.Fatal(err)
			}
			state := session.Context().Cookies
			if state.Observed != tc.present || state.Unresolved != 0 {
				t.Fatalf("case %d split %d matched %v pending %d", i, split, state.Observed, state.Unresolved)
			}

		}
	}
}

func TestFactArgumentBinding(t *testing.T) {
	var s secvec.FieldSession

	for i, tc := range []struct {
		kind                 ragel.FlowKind
		before, value, after string
		want                 int32
		view                 ragel.GrammarView
	}{
		{plans.FlowPayload, "", "ps aux", "", fielddecision.CommandArgument, ragel.RawView},
		{plans.FlowForm, "page=", "ps+aux", "&d=5", fielddecision.CommandArgument, ragel.FormView},
		{plans.FlowCookie, "u=3; k=", "ps%20aux", "; n=4", fielddecision.CommandArgument, ragel.PercentView},
		{plans.FlowQuery, "book=", "ps%20aux", "&note=ok", fielddecision.CommandArgument, ragel.PercentView},
		{plans.FlowCookie, "x=", "ps+aux", "", 0, 0},
		{plans.FlowCookie, "ps aux=", "label", "", 0, 0},
		{plans.FlowCookie, "x=ps; a=", "aux", "", 0, 0},
		{plans.FlowRequest, "GET / HTTP/1.1\r\nX-Label: ", "ps aux", "\r\n\r\n", 0, 0},
		{plans.FlowRequest, "GET / HTTP/1.1\r\nCookie: tag=", "ps%20aux", "\r\n\r\n", fielddecision.CommandArgument, ragel.PercentView},
	} {
		data := []byte(tc.before + tc.value + tc.after)
		for j := 0; j <= len(data); j++ {

			if err := s.Reset(tc.kind, 53, func(secvec.FieldResult) {}); err != nil {
				t.Fatal(err)
			}
			if _, err := s.Feed(data[:j], false); err != nil {
				t.Fatal(err)
			}
			if _, err := s.Feed(data[j:], true); err != nil {
				t.Fatal(err)
			}
			v := s.Context()
			lo := 53 + len(tc.before)
			if v.ArgumentRole != tc.want || v.ArgumentRole != 0 && (v.Argument.View != tc.view || v.Argument.RawStart != lo || v.Argument.RawEnd != lo+len(tc.value)) {
				t.Fatalf("case %d split %d got %+v", i, j, v)
			}
		}
	}
}

type projectionRecorder struct{ rows []secvec.ProjectedField }

func (s *projectionRecorder) AcceptProjection(v secvec.ProjectedField) { s.rows = append(s.rows, v) }

func TestFactProjectionHasNoSource(t *testing.T) {
	var dst projectionRecorder
	var p secvec.ProjectionProgress
	origin := secvec.FieldWitness{RawStart: 7, RawEnd: 8}
	facts := ragel.TerminalFacts{Forms: fieldplan.ScalarInteger, Rollup: ragel.Rollup{Width: 1, Complete: true}}
	p.CommitTerminal(origin, facts, &dst)
	if p.Incomplete() || len(dst.rows) != 1 || dst.rows[0].Origin != origin || dst.rows[0].Vector[secvec.DimNumericPurity] != 1 {
		t.Fatal("committed numeric facts lost")
	}
	facts.Rollup.Complete = false
	p.CommitTerminal(origin, facts, &dst)
	if !p.Incomplete() || len(dst.rows) != 1 {
		t.Fatal("missing evidence treated as success")
	}
}
