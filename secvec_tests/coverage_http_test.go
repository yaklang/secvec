//go:build minirehs_regions

package secvec_tests

import (
	"fmt"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
	cookieplan "github.com/yaklang/secvec/plans/cookie"
)

// All offsets come from the known wire layout. In particular, looking up
// the value by its contents would silently accept a preceding occurrence.
func TestCoverageHTTPRequestTargets(t *testing.T) {
	const tail = " HTTP/1.1\r\nHost: example.test\r\n\r\n"
	for _, path := range []string{"/cart", "https://example.test/cart", "/cart%3Fview"} {
		t.Run(path, func(t *testing.T) {
			const query = "filter=red?nav&mark=a%26b%3Dc&mark=a%26b%3Dc&empty=&flag"
			head := "GET " + path + "?"
			wire := head + query + tail
			m := checkFrame(t, plans.Request(), wire)
			paths := m.only(plans.Path)
			if m.status != 0 || len(paths) != 1 || paths[0].RawStart != base+4 || paths[0].RawEnd != base+4+len(path) {
				t.Fatalf("target ownership: paths=%d status=%d", len(paths), m.status)
			}
			want := []string{"filter", "red?nav", "mark", "a%26b%3Dc", "mark", "a%26b%3Dc", "empty", "", "flag"}
			fields := m.only(plans.QueryName, plans.QueryValue)
			if len(fields) != len(want) {
				t.Fatalf("target field count=%d", len(fields))
			}
			at := base + len(head)
			for i, f := range fields {
				role := plans.QueryName
				if i%2 == 1 {
					role = plans.QueryValue
				}
				if f.Role != role || f.RawStart != at || f.RawEnd != at+len(want[i]) || wire[f.RawStart-base:f.RawEnd-base] != want[i] {
					t.Fatalf("target field %d role=%d interval=[%d,%d) expected start=%d", i, f.Role, f.RawStart, f.RawEnd, at)
				}
				at += len(want[i]) + 1
			}
			for _, i := range []int{3, 5} {
				f := fields[i]
				if f.Derived.Bytes != 5 || !f.Derived.ContainsByte('&') || !f.Derived.ContainsByte('=') || f.Raw.ContainsByte('&') || f.Raw.ContainsByte('=') {
					t.Errorf("escaped query field changed framing on occurrence %d", i)
				}
			}
		})
	}
}

// An input chunk may contain the tail of one message and one or more
// complete later messages. Never consume the latter as trailing body data.
func TestCoverageHTTPMessageReuse(t *testing.T) {
	const simple = "GET /?colour=blue+sky HTTP/1.1\r\nCookie: tone=mint\r\n\r\n"
	const response = "HTTP/1.1 204 No Content\r\nSet-Cookie: tone=blue; Secure\r\n\r\n"
	const text = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 4\r\n\r\nmint"
	form := post(formType, "colour=blue+sky")
	frames := []struct {
		wire  string
		plan  *ragel.MachinePlan
		role  ragel.Role
		value string
	}{
		{form, plans.Request(), plans.FormValue, "blue+sky"},
		{simple, plans.Request(), plans.QueryValue, "blue+sky"},
		{response, plans.Response(), plans.CookieValue, "blue"},
		{text, plans.Response(), plans.Body, "mint"},
		{simple, plans.Request(), plans.QueryValue, "blue+sky"},
	}
	var blob strings.Builder
	for _, v := range frames {
		blob.WriteString(v.wire)
	}
	var cursor ragel.MachineCursor
	for _, stride := range []int{1, 9, blob.Len()} {
		left := blob.String()
		for i, v := range frames {
			m := frame(t, &cursor, v.plan, left, stride)
			if m.stats.Consumed != len(v.wire) || m.status != 0 {
				t.Fatalf("message %d consumed %d/%d status=%d", i, m.stats.Consumed, len(v.wire), m.status)
			}
			f := m.only(v.role)
			if len(f) != 1 || left[f[0].RawStart-base:f[0].RawEnd-base] != v.value {
				t.Fatalf("message %d inherited an earlier direction or role", i)
			}
			if v.role == plans.QueryValue || v.role == plans.FormValue {
				wantPlus := v.role == plans.QueryValue
				if f[0].Derived.ContainsByte('+') != wantPlus || f[0].Derived.ContainsByte(' ') == wantPlus {
					t.Errorf("message %d inherited the preceding decoder", i)
				}
			}
			attributes := 0
			if v.wire == response {
				attributes = 1
			}
			if (m.flags&plans.NoBody != 0) != (v.wire == response) || len(m.only(plans.AttributeName)) != attributes {
				t.Errorf("message %d retained no-body or attribute state", i)
			}
			left = left[m.stats.Consumed:]
		}
		if left != "" {
			t.Fatal("unaccounted message tail")
		}
	}
}

func TestCoverageCookieLedgerCapacity(t *testing.T) {
	// Exact-name slots are finite. Overflow of the name index must leave
	// the remaining roles, terminal offsets and prior names available.
	names := make([]string, 65)
	for i := range names {
		names[i] = "item" + strconv.Itoa(i) + "=7"
	}
	text := strings.Join(names, "; ") + "; item0=8; item64=9"
	for _, p := range []*ragel.ListProgram{cookieplan.Fields(), cookieplan.ScreenFields()} {
		one := cookieFields(t, p, text, 0, 0)
		parts := cookieFields(t, p, text, 3, 1024)
		if !reflect.DeepEqual(one, parts) {
			t.Fatal("fragmentation changed retained name identities")
		}
		if len(one.slots) != 67 || one.stats.Fields != 134 {
			t.Fatalf("name saturation dropped slots=%d fields=%d", len(one.slots), one.stats.Fields)
		}
		for i, f := range one.slots {
			unknown := i == 64 || i == 66
			if f.pair.DuplicateUnknown != unknown || f.pair.Duplicate != (i == 65) || (f.status&ragel.Overflow != 0) != unknown {
				t.Errorf("exact-name slot %d unknown=%t duplicate=%t status=%d", i, f.pair.DuplicateUnknown, f.pair.Duplicate, f.status)
			}
			if f.value.Role != plans.CookieValue || f.value.RawEnd != base+f.pair.End || f.value.Raw.Bytes != 1 || f.value.RawStart != base+f.pair.Equal+1 {
				t.Errorf("name budget changed a committed value at %d", i)
			}
		}
	}
}

// Split the same logical form body on either side of every content byte.
// The percent transform and argument delimiters each have a different owner.
func TestCoverageHTTPChunkCutMatrix(t *testing.T) {
	const body = "id=1&item=blue%20sky&sum=2%2B3"
	const head = "POST /cart HTTP/1.1\r\nContent-Type: " + formType + "\r\nTransfer-Encoding: chunked\r\n\r\n"
	starts := []int{0, 3, 5, 10, 21, 25}
	widths := []int{2, 1, 4, 10, 3, 5}
	for cut := 1; cut < len(body); cut++ {
		t.Run(strconv.Itoa(cut), func(t *testing.T) {
			header1 := fmt.Sprintf("%x\r\n", cut)
			header2 := fmt.Sprintf("\r\n%x\r\n", len(body)-cut)
			wire := head + header1 + body[:cut] + header2 + body[cut:] + "\r\n0\r\n\r\n"
			m := checkFrame(t, plans.Request(), wire)
			fields := m.only(plans.FormName, plans.FormValue)
			if len(fields) != len(starts) || m.status != 0 || m.stats.Consumed != len(wire) {
				t.Fatalf("cut %d lost a pair or EOF, fields=%d status=%d", cut, len(fields), m.status)
			}
			for i, f := range fields {
				a, b := starts[i], starts[i]+widths[i]
				lo, hi := base+len(head)+len(header1)+a, base+len(head)+len(header1)+b
				if cut <= a {
					lo += len(header2)
				}
				if cut < b {
					hi += len(header2)
				}
				if f.RawStart != lo || f.RawEnd != hi || f.Raw.Bytes != widths[i] || f.Discontinuous != (a < cut && cut < b) {
					t.Errorf("chunk envelope slot=%d got [%d,%d) width=%d discontinuous=%t want [%d,%d)", i, f.RawStart, f.RawEnd, f.Raw.Bytes, f.Discontinuous, lo, hi)
				}
			}
			if fields[3].Derived.Bytes != 8 || !fields[3].Derived.ContainsByte(' ') || fields[5].Derived.Expr.Last != (ragel.Constant{Numerator: 5, Denominator: 1}) {
				t.Error("chunk boundary changed the decoded word or arithmetic")
			}
		})
	}
}
