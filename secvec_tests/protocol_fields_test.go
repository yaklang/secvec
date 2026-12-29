package secvec_tests

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
	"github.com/yaklang/secvec/vecplan"
)

type message struct {
	fields []ragel.MachineField
	events []ragel.GrammarEvent
	stats  ragel.MachineStats
	status ragel.GrammarStatus
	flags  uint64
}

func (m message) only(roles ...ragel.Role) []ragel.MachineField {
	var out []ragel.MachineField
	for _, f := range m.fields {
		for _, role := range roles {
			if f.Role == role {
				out = append(out, f)
				break
			}
		}
	}
	return out
}

// Return the suffix to the caller, including when a complete message
// ends in the middle of a chunk. Exercise Reset on the same cursor.
func frame(t *testing.T, c *ragel.MachineCursor, plan *ragel.MachinePlan, raw string, step int) message {
	t.Helper()
	var m message
	if err := c.Reset(plan, base, func(f ragel.MachineField) { m.fields = append(m.fields, f) }); err != nil {
		t.Fatal(err)
	}
	if err := c.Observe(func(e ragel.GrammarEvent) { m.events = append(m.events, e) }); err != nil {
		t.Fatal(err)
	}
	for at := 0; at < len(raw) && !c.Done(); {
		end := min(len(raw), at+step)
		b := []byte(raw[at:end])
		n, err := c.Feed(b, false)
		clear(b)
		if err != nil || n <= 0 || n > len(b) || n != len(b) && !c.Done() {
			t.Fatalf("step %d consumed %d/%d, err=%v", step, n, len(b), err)
		}
		at += n
		if c.Offset() != base+at || c.Stats().Consumed != at {
			t.Fatal("non-monotone cursor")
		}
	}
	if !c.Done() {
		if n, err := c.Feed(nil, true); err != nil || n != 0 || !c.Done() {
			t.Fatalf("finish consumed %d, err=%v", n, err)
		}
	}
	m.stats, m.status, m.flags = c.Stats(), c.Status(), c.Flags()
	if m.stats.Fields != len(m.fields)+m.stats.Dropped || m.stats.Events != len(m.events) {
		t.Fatalf("accounting %+v", m.stats)
	}
	position := base
	rawBytes := 0
	for i, f := range m.fields {
		if f.Ordinal != i || f.RawStart < position || f.RawEnd < f.RawStart || f.RawEnd > c.Offset() || !f.Discontinuous && f.RawEnd-f.RawStart != f.Raw.Bytes {
			t.Fatalf("non-local field %d role=%d span=[%d,%d) after=%d bytes=%d", i, f.Role, f.RawStart, f.RawEnd, position, f.Raw.Bytes)
		}
		position = f.RawEnd
		rawBytes += f.Raw.Bytes
	}
	if m.status&(ragel.Partial|ragel.Overflow) == 0 && rawBytes != m.stats.RawBytes {
		t.Fatalf("committed bytes=%d charged=%d", rawBytes, m.stats.RawBytes)
	}
	for _, e := range m.events {
		if e.Field < 0 || e.Field >= len(m.fields) {
			if m.status&(ragel.Partial|ragel.Overflow) != 0 {
				continue
			}
			t.Fatalf("unowned event %+v", e)
		}
		f := m.fields[e.Field]
		if f.Role != e.Role || e.RawStart < f.RawStart || e.RawEnd > f.RawEnd || e.RawEnd < e.RawStart {
			t.Fatalf("event escaped field %d [%d,%d): %+v", f.Ordinal, f.RawStart, f.RawEnd, e)
		}
	}
	return m
}

func checkFrame(t *testing.T, p *ragel.MachinePlan, raw string) message {
	t.Helper()
	var c ragel.MachineCursor
	full := frame(t, &c, p, raw, len(raw))
	for _, n := range []int{1, 7} {
		if got := frame(t, &c, p, raw, n); !reflect.DeepEqual(got, full) {
			t.Fatalf("changed output across step=%d or workspace reuse", n)
		}
	}
	return full
}

func post(media, body string) string {
	return fmt.Sprintf("POST /cart HTTP/1.1\r\nHost: example.test\r\nContent-Type: %s\r\nContent-Length: %d\r\n\r\n%s", media, len(body), body)
}

const formType = "application/x-www-form-urlencoded"

// TestCompiledFormViewsAndSource, TestCookieFieldSeparation,
// TestArgumentAssignment and TestInvocationOwnership, on the new plans.
func TestFeatureFramedPayloadParity(t *testing.T) {
	for _, input := range []string{"axios(item)", "cost=6*4", "(7-2)*3", "plain", "99.5", "名称"} {
		payload := vecplan.Payload([]byte(input)).Raw
		// A raw '=' terminates a key. Keep that separator encoded in the
		// key tests and compare the decoded projection to the same payload.
		key := strings.ReplaceAll(input, "=", "%3D")
		for _, tc := range []struct {
			name    string
			role    ragel.Role
			message string
			view    ragel.GrammarView
		}{
			{"query-key", plans.QueryName, "GET /?" + key + "=x HTTP/1.1\r\n\r\n", ragel.PercentView},
			{"query-value", plans.QueryValue, "GET /?x=" + input + " HTTP/1.1\r\n\r\n", ragel.PercentView},
			{"form-key", plans.FormName, post(formType, key+"=x"), ragel.FormView},
			{"form-value", plans.FormValue, post(formType, "x="+input), ragel.FormView},
			{"cookie", plans.CookieValue, "GET / HTTP/1.1\r\nCookie: x=" + input + "\r\n\r\n", ragel.PercentView},
			{"body", plans.Body, post("text/plain", input), ragel.RawView},
		} {
			t.Run(tc.name+"/"+input, func(t *testing.T) {
				m := checkFrame(t, plans.Request(), tc.message)
				v := m.only(tc.role)
				if len(v) != 1 || m.stats.Consumed != len(tc.message) || m.status != 0 {
					t.Fatalf("fields=%d consumed=%d status=%d", len(v), m.stats.Consumed, m.status)
				}
				f := v[0]
				spelling, raw := input, payload
				if tc.role == plans.QueryName || tc.role == plans.FormName {
					spelling = key
					raw = vecplan.Payload([]byte(spelling)).Raw
				}
				if f.Raw != raw || f.Derived.View != tc.view || tc.message[f.RawStart-base:f.RawEnd-base] != spelling {
					t.Fatalf("role=%d raw facts or field spelling differ, view=%d", f.Role, f.Derived.View)
				}
				if tc.view != ragel.RawView {
					derived := f.Derived
					derived.View = ragel.RawView
					want := payload
					if spelling != input {
						// The assignment operator came from the encoded key.
						// It has the same value but additional provenance.
						want.Expr.Gaps |= ragel.GapEncoded
						want.Boundaries |= ragel.MorphBoundEncEscape | ragel.MorphBoundDecodeDelta
					}
					if derived != want {
						actual, expected := reflect.ValueOf(derived), reflect.ValueOf(want)
						for i := 0; i < actual.NumField(); i++ {
							if !actual.Field(i).Equal(expected.Field(i)) {
								t.Errorf("decoded %s differs: %+v want %+v", actual.Type().Field(i).Name, actual.Field(i), expected.Field(i))
							}
						}
					}
				}
				n := len(spelling)
				if spelling != input {
					n += len(input) - strings.IndexByte(input, '=')
				}
				if tc.role != plans.Body {
					n++ // the companion x
				}
				starts := 0
				if input == "axios(item)" {
					starts = 1
				}
				if m.stats.MatcherSteps != n || m.stats.IslandStarts != starts {
					t.Fatalf("matcher or island restarted: %+v want steps=%d", m.stats, n)
				}
			})
		}
	}
}

// A field boundary flushes a pending percent nibble, a candidate head
// and a partial expression. The remaining carries are in TestFeatureFieldCarry.
func TestFeatureParameterOwnership(t *testing.T) {
	const data = "bare&empty=&=green&name=a%26b%3Dc=d&name=two&cost%3D2%2B3=x&axios=(item)&a=2%2B&b=4&c=%4&d=1"
	for _, tc := range []struct {
		name, wire string
		key, value ragel.Role
		view       ragel.GrammarView
	}{
		{"query", "GET /?" + data + " HTTP/1.1\r\n\r\n", plans.QueryName, plans.QueryValue, ragel.PercentView},
		{"form", post(formType, data), plans.FormName, plans.FormValue, ragel.FormView},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := checkFrame(t, plans.Request(), tc.wire)
			fields := m.only(tc.key, tc.value)
			want := []string{"bare", "empty", "", "", "green", "name", "a%26b%3Dc=d", "name", "two", "cost%3D2%2B3", "x", "axios", "(item)", "a", "2%2B", "b", "4", "c", "%4", "d", "1"}
			if len(fields) != len(want) {
				t.Fatalf("split into %d fields, want %d", len(fields), len(want))
			}
			start := base + strings.Index(tc.wire, data)
			for i, f := range fields {
				role := tc.value
				if i == 0 || i%2 == 1 {
					role = tc.key
				}
				if f.Role != role || f.RawStart != start || f.RawEnd != start+len(want[i]) || f.Derived.View != tc.view ||
					tc.wire[f.RawStart-base:f.RawEnd-base] != want[i] || f.Derived.Islands != 0 {
					t.Fatalf("field %d role=%d span=[%d,%d) expected role=%d start=%d", i, f.Role, f.RawStart, f.RawEnd, role, start)
				}
				start += len(want[i]) + 1
			}
			f := fields[6].Derived
			if f.Bytes != 7 || !f.ContainsByte('&') || !f.ContainsByte('=') {
				t.Fatalf("encoded separator changed the assignment: bytes=%d", f.Bytes)
			}
			x := fields[9].Derived.Expr
			if x.Assignments != 1 || x.Last.Numerator != 5 || x.Last.Denominator != 1 {
				t.Fatalf("key assignment %+v", x)
			}
			// A decoded trailing operator is a production-local error.
			// It does not invalidate the percent decoder or the envelope.
			left, right := fields[14].Derived, fields[16].Derived
			if left.Expr.Status != ragel.Invalid|ragel.Recovered || left.Status != 0 || left.Transform != 0 ||
				right.Expr.Reductions != 0 || right.Expr.Status != 0 || fields[16].Status != 0 {
				t.Errorf("expression recovery left=%+v right=%+v left view=%d transform=%d", left.Expr, right.Expr, left.Status, left.Transform)
			}
			if fields[18].Derived.Transform&(ragel.Invalid|ragel.Recovered) != ragel.Invalid|ragel.Recovered ||
				fields[20].Derived.Bytes != 1 || !fields[20].Derived.ContainsByte('1') || fields[20].Status != 0 {
				t.Errorf("decoder recovery transform=%d next status=%d", fields[18].Derived.Transform, fields[20].Status)
			}
		})
	}
}

func TestFeatureRoleSpecificPlus(t *testing.T) {
	const data = "one=2+3&two=2%2B3&three=blue+green"
	body := post(formType, data)
	input := strings.Replace(body, "/cart ", "/cart?"+data+" ", 1)
	m := checkFrame(t, plans.Request(), input)
	for _, role := range []ragel.Role{plans.QueryValue, plans.FormValue} {
		f := m.only(role)
		if len(f) != 3 {
			t.Fatalf("role=%d values=%d", role, len(f))
		}
		query := role == plans.QueryValue
		for _, i := range []int{0, 2} {
			if f[i].Derived.ContainsByte('+') != query || f[i].Derived.ContainsByte(' ') == query || !f[i].Raw.ContainsByte('+') {
				t.Fatalf("role=%d field=%d wrong literal plus", role, i)
			}
		}
		reductions := 0
		if query {
			reductions = 1
		}
		if f[0].Derived.Expr.Reductions != reductions ||
			f[1].Derived.Expr.Last.Numerator != 5 || f[1].Derived.Expr.Last.Denominator != 1 || !f[1].Derived.ContainsByte('+') || f[1].Derived.ContainsByte(' ') {
			t.Fatalf("role=%d literal or escaped plus used the wrong grammar", role)
		}
	}
}
