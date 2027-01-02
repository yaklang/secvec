package secvec_tests

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
)

func ExampleRequest() {
	packet := []byte("GET /orders?lang=en HTTP/1.1\r\nCookie: theme=light\r\n\r\n")
	var cursor ragel.MachineCursor
	if err := cursor.Reset(plans.Request(), 0, func(f ragel.MachineField) {
		switch f.Role {
		case plans.Method, plans.Path, plans.QueryValue, plans.CookieValue:
			fmt.Println(string(packet[f.RawStart:f.RawEnd]))
		}
	}); err != nil {
		panic(err)
	}
	if _, err := cursor.Feed(packet, true); err != nil {
		panic(err)
	}
	// Output:
	// GET
	// /orders
	// en
	// light
}

const offset = 17

type result struct {
	fields []ragel.MachineField
	flags  uint64
	status ragel.GrammarStatus
	stats  ragel.MachineStats
}

func parse(t *testing.T, plan *ragel.MachinePlan, raw string, cut int) result {
	t.Helper()
	var c ragel.MachineCursor
	var r result
	if err := c.Reset(plan, offset, func(f ragel.MachineField) { r.fields = append(r.fields, f) }); err != nil {
		t.Fatal(err)
	}
	b := []byte(raw)
	for at := 0; !c.Done(); {
		stop := len(b)
		if cut < 0 {
			stop = min(stop, at+1)
		} else if at == 0 && cut > 0 {
			stop = cut
		}
		n, err := c.Feed(b[at:stop], stop == len(b))
		if err != nil || n != stop-at || n == 0 && !c.Done() {
			t.Fatalf("feed at %d, consumed %d, err %v", at, n, err)
		}
		at += n
	}
	r.flags, r.status, r.stats = c.Flags(), c.Status(), c.Stats()
	if c.Offset() != len(raw)+offset || r.stats.Consumed != len(raw) {
		t.Fatal("wrong wire offsets")
	}
	return r
}

func (r result) values(role ragel.Role) []ragel.MachineField {
	var fields []ragel.MachineField
	for _, f := range r.fields {
		if f.Role == role {
			fields = append(fields, f)
		}
	}
	return fields
}

func TestRequestFields(t *testing.T) {
	const raw = "POST /orders?q=a+b%21 HTTP/1.1\r\nCookie: theme=\"a;b\"; n=; n=42\r\n" +
		"Content-Type: application/x-www-form-urlencoded; charset=UTF-8\r\nContent-Length: 9\r\n\r\nx=a+b%21&"
	r := parse(t, plans.Request(), raw, 0)
	if r.status != 0 || r.flags != plans.HasLength|plans.HasMedia|plans.Form {
		t.Fatalf("flags=%x status=%d", r.flags, r.status)
	}
	for _, tc := range []struct {
		role   ragel.Role
		values []string
	}{
		{plans.Method, []string{"POST"}}, {plans.Path, []string{"/orders"}},
		{plans.QueryValue, []string{"a+b%21"}}, {plans.FormValue, []string{"a+b%21"}},
		{plans.CookieName, []string{"theme", "n", "n"}}, {plans.CookieValue, []string{`"a;b"`, "", "42"}},
	} {
		var got []string
		for _, f := range r.values(tc.role) {
			got = append(got, raw[f.RawStart-offset:f.RawEnd-offset])
		}
		if !reflect.DeepEqual(got, tc.values) {
			t.Fatalf("role %d got %q want %q", tc.role, got, tc.values)
		}
	}
	q, v := r.values(plans.QueryValue)[0], r.values(plans.FormValue)[0]
	if q.Derived.View != ragel.PercentView || !q.Derived.ContainsByte('+') || q.Derived.ContainsByte(' ') ||
		v.Derived.View != ragel.FormView || v.Derived.ContainsByte('+') || !v.Derived.ContainsByte(' ') {
		t.Fatal("mixed query and form decoding")
	}
}

func TestResponseScope(t *testing.T) {
	const raw = "HTTP/1.1 204 No Content\r\nSet-Cookie: theme=light; Path=/; Secure; HttpOnly\r\n\r\n"
	r := parse(t, plans.Response(), raw, -1)
	if r.status != 0 || r.flags&plans.NoBody == 0 || len(r.values(plans.AttributeName)) != 3 || len(r.values(plans.CookieName)) != 1 || len(r.values(plans.AttributeValue)) != 1 {
		t.Fatalf("incorrect response scope: %+v", r.stats)
	}
}

func TestChunkedAndCuts(t *testing.T) {
	const raw = "POST /items?q=two HTTP/1.1\r\nCoOkIe: a=b; c=d\r\nTRANSFER-ENCODING: chunked\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\n3\r\nx=%\r\n3;ok\r\n41b\r\n0\r\nCheck: ok\r\n\r\n"
	want := parse(t, plans.Request(), raw, 0)
	form := want.values(plans.FormValue)
	if want.status != 0 || len(form) != 1 || !form[0].Discontinuous || form[0].Derived.Bytes != 2 || !form[0].Derived.ContainsByte('A') || len(want.values(plans.TrailerName)) != 1 {
		t.Fatalf("fragmented entity: status=%d fields=%d flags=%x", want.status, len(form), want.flags)
	}
	for cut := -1; cut < len(raw); cut++ {
		if got := parse(t, plans.Request(), raw, cut); !reflect.DeepEqual(got, want) {
			t.Fatalf("different facts at split %d", cut)
		}
	}
}

func TestAmbiguityAndTruncation(t *testing.T) {
	const start = "POST / HTTP/1.1\r\n"
	const media = "Content-Type: application/x-www-form-urlencoded\r\n"
	for _, extra := range []string{"Content-Type: application/json\r\n", "Content-Length: 3\r\n"} {
		r := parse(t, plans.Request(), start+media+extra+"Content-Length: 3\r\n\r\nx=y", -1)
		if r.status&ragel.Invalid == 0 || len(r.values(plans.FormName)) != 0 {
			t.Fatalf("ambiguous metadata activated a grammar: %x", r.flags)
		}
	}
	r := parse(t, plans.Request(), start+"Broken\r\nCookie: n=9\r\nContent-Length: 6\r\n\r\nabc", -1)
	if r.status&(ragel.Partial|ragel.Recovered) != (ragel.Partial|ragel.Recovered) || len(r.values(plans.CookieValue)) != 1 {
		t.Fatalf("lost committed facts or status %d", r.status)
	}
	r = parse(t, plans.Request(), start+"Cookie: "+strings.Repeat("x=1;", 600)+"\r\n\r\n", 0)
	if r.status&ragel.Overflow == 0 || len(r.fields) != 1024 || r.stats.Dropped == 0 {
		t.Fatal("missing field budget")
	}
}
