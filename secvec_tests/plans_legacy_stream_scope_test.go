package secvec_tests

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
)

func TestLegacyStreamHeaderOwnership(t *testing.T) {
	p := legacyFlowPlan(t, 0)
	for _, dir := range []struct {
		name, start, other string
		kind               ragel.FlowKind
	}{
		{"request", "GET /notes HTTP/1.1\r\n", "Set-Cookie: shade=red; Path=/\r\n", plans.FlowRequest},
		{"response", "HTTP/1.1 204 Done\r\n", "Cookie: shade=red; Path=/\r\n", plans.FlowResponse},
	} {
		t.Run(dir.name, func(t *testing.T) {
			const duplicated = "X-Note: \t 蓝 sky \t\r\nx-note:\r\nX-NOTE: third: value\r\n"
			m := legacyStreamCase{dir.kind, 57, dir.start + duplicated + dir.other + "\r\n", "GET /next HTTP/1.1\r\n\r\n"}
			x := m.invariant(t, p)
			if x.status != 0 {
				t.Fatal("valid repeated properties", x.status)
			}
			values := m.fields(t, x, plans.FlowHeaderValue, "蓝 sky", "", "third: value", "shade=red; Path=/")
			for i, prefix := range []string{"X-Note: \t ", "X-Note: \t 蓝 sky \t\r\nx-note:", "X-Note: \t 蓝 sky \t\r\nx-note:\r\nX-NOTE: "} {
				if values[i].facts.RawStart != m.base+len(dir.start)+len(prefix) {
					t.Fatalf("occurrence %d starts at %d", i, values[i].facts.RawStart)
				}
			}
			m.fields(t, x, plans.FlowCookieName)
			m.fields(t, x, plans.FlowSetCookieName)
			m.fields(t, x, plans.FlowAttributeName)
		})
	}
}

func TestLegacyStreamQuotedValues(t *testing.T) {
	p := legacyFlowPlan(t, 0)
	for _, tc := range []struct {
		name, value string
		quoted      bool
	}{
		{"empty", "", false}, {"empty-quoted", "\"\"", true}, {"equals", "a=b=c", false},
		{"encoded", "a%3Bb%3Dc", false}, {"quoted-separator", "\"a;b\"", true},
		{"escaped-quote", "\"蓝\\\"色\"", true}, {"escaped-before-separator", "\"a\\\";b\"", true},
		{"even-backslashes", "\"blue\\\\\"", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const head = "GET / HTTP/1.1\r\nCookie: "
			const key = "tone="
			body := key + tc.value + "; marker=ok"
			m := legacyStreamCase{plans.FlowRequest, 211, head + body + "\r\n\r\n", "GET /more HTTP/1.1\r\n\r\n"}
			x := m.invariant(t, p)
			if x.status != 0 {
				t.Fatalf("complete quoted entry: status %d", x.status)
			}
			m.fields(t, x, plans.FlowCookieName, "tone", "marker")
			values := m.fields(t, x, plans.FlowCookieValue, tc.value, "ok")
			at := m.base + len(head)
			for i, f := range values {
				e := f.item
				if !f.hasItem || e.Start != at || e.End != f.facts.RawEnd || e.Equal+1 != f.facts.RawStart || e.First != (i == 0) ||
					e.Quoted != (tc.quoted && i == 0) || e.Unbalanced || e.Status != 0 || e.Duplicate || e.DuplicateUnknown {
					t.Fatalf("value %d has item %t pair %+v status %d", i, f.hasItem, e.ListPair, e.Status)
				}
				at += len(key) + len(tc.value) + len("; ")
			}
		})
	}
}

func TestLegacyStreamAttributeScopes(t *testing.T) {
	p := legacyFlowPlan(t, 0)
	for _, value := range []string{"\"sky\"", "\"蓝\\\"色\"", "a%3Bb", "a=b"} {
		t.Run(value, func(t *testing.T) {
			const head = "HTTP/1.1 204 Done\r\nSet-Cookie: Path="
			const tail = "; Path=/a; Secure; Secure\r\nSet-Cookie: Path=; Path=/b; HttpOnly\r\n\r\n"
			m := legacyStreamCase{plans.FlowResponse, 41, head + value + tail, "GET / HTTP/1.1\r\n\r\n"}
			x := m.invariant(t, p)
			m.fields(t, x, plans.FlowSetCookieName, "Path", "Path")
			main := m.fields(t, x, plans.FlowSetCookieValue, value, "")
			names := m.fields(t, x, plans.FlowAttributeName, "Path", "Secure", "Secure", "Path", "HttpOnly")
			m.fields(t, x, plans.FlowAttributeValue, "/a", "/b")
			if main[0].facts.RawStart != m.base+len(head) || names[0].facts.RawStart != m.base+len(head+value+"; ") ||
				main[1].facts.RawStart != m.base+len(head+value)+strings.Index(tail, "; Path=/b") || names[3].facts.RawStart != main[1].facts.RawEnd+2 {
				t.Fatal("primary pair or repeated attribute bound to a different line")
			}
			for _, f := range x.fields {
				if f.hasItem || f.id.Part == plans.FlowCookieValue || f.id.Part == plans.FlowCookieName {
					t.Fatal("request list state in response")
				}
			}
		})
	}
}

// The same cursor handles a partially observed request, a complete request
// with duplicates, a response and a fresh request at different origins.
func TestLegacyStreamResetIsolation(t *testing.T) {
	for _, budget := range []int{4, 8} {
		t.Run(fmt.Sprintf("budget-%d", budget), func(t *testing.T) {
			legacyStreamResetChain(t, legacyFlowPlan(t, budget))
		})
	}
}

func legacyStreamResetChain(t *testing.T, p *ragel.FlowPlan) {
	const first = "GET /first HTTP/1.1\r\nCookie: tone=one; tone=two\r\n\r\n"
	const second = "HTTP/1.1 204 Done\r\nSet-Cookie: tone=three; Path=/\r\n\r\n"
	const third = "POST /last HTTP/1.1\r\nCookie: tone=four\r\nContent-Length: 3\r\n\r\nx=y"
	const start = 101
	chain := []legacyStreamCase{
		{plans.FlowRequest, start, first, second + third},
		{plans.FlowResponse, start + len(first), second, third},
		{plans.FlowRequest, start + len(first+second), third, ""},
	}
	var c ragel.FlowCursor
	for _, abandoned := range []string{
		"GET /first?q=bl%7", "GET / HTTP/1.1\r\nCookie: tone=tea; next=\"blue",
		"POST / HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 8\r\n\r\nx=bl%",
		"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nbl",
	} {
		var old legacyStreamTrace
		if err := c.Reset(p, plans.FlowRequest, 0, &old); err != nil {
			t.Fatal(err)
		}
		if n, err := c.Feed([]byte(abandoned), false); err != nil || n != len(abandoned) || c.Done() || c.Status()&ragel.Partial == 0 {
			t.Fatalf("unfinished prefix %d bytes: used %d status %d err %v", len(abandoned), n, c.Status(), err)
		}
		before := len(old.fields)
		for i, m := range chain {
			var clean ragel.FlowCursor
			want := m.read(t, p, &clean)
			x := m.read(t, p, &c, 0, 1, len(m.message)/2, len(m.message)-1)
			if !reflect.DeepEqual(x, want) || x.status != 0 || len(old.fields) != before {
				for _, f := range x.fields {
					if f.hasItem {
						e := f.item
						t.Logf("item [%d,%d) duplicate=%v unknown=%v overflow=%v", e.Start, e.End, e.Duplicate, e.DuplicateUnknown, e.Status&ragel.Overflow != 0)
					}
				}
				t.Fatalf("message %d after prefix length %d: statuses reused=%d fresh=%d overflow=%v equal=%v previous sink changed=%v",
					i, len(abandoned), x.status, want.status, x.status&ragel.Overflow != 0, reflect.DeepEqual(x, want), len(old.fields) != before)
			}
			switch i {
			case 0:
				v := m.fields(t, x, plans.FlowCookieValue, "one", "two")
				if !v[0].hasItem || v[0].item.Duplicate || !v[1].hasItem || !v[1].item.Duplicate {
					t.Fatal("duplicate ledger lost request scope")
				}
			case 1:
				m.fields(t, x, plans.FlowSetCookieValue, "three")
				m.fields(t, x, plans.FlowCookieValue)
			case 2:
				v := m.fields(t, x, plans.FlowCookieValue, "four")[0]
				if !v.hasItem || v.item.Duplicate || v.item.DuplicateUnknown || v.item.Start != m.base+strings.Index(third, "tone=") {
					t.Fatal("new ledger or source origin")
				}
				m.fields(t, x, plans.FlowFormValue)
				m.plainBody(t, x, legacyStreamRun{len(third) - 3, len(third)})
			}
		}
	}
}
