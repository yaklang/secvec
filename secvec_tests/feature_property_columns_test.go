//go:build secvec_accuracy_wip

package secvec_tests

import (
	"fmt"
	sv "github.com/yaklang/secvec"
	"math"
	"strings"
	"testing"
)

func TestHTTPHeaderParameterColumns(t *testing.T) {
	var w sv.FlowWorkspace
	for _, tc := range []struct {
		fields string
		values []string
	}{
		{"User-Agent: oak  sky \t\r\nX-Color:  tea%20and+mint \r\n", []string{"oak  sky", "tea%20and+mint"}},
		{"X-Color: first\r\nX-Color: second\r\nReferer: https://example.org/path?q=7\r\n", []string{"first", "second", "https://example.org/path?q=7"}},
		{"Authorization: bAsIc   demo-text  \r\nX-Color: Basic   demo-text\r\n", []string{"demo-text", "Basic   demo-text"}},
		{"Authorization: Bearer   blue.sky\r\n", []string{"blue.sky"}},
		{"Authorization: basic\r\n", []string{"basic"}},
		{"User-Agent: " + strings.Repeat("a", 3200) + "\r\n", []string{strings.Repeat("a", 3200)}},
	} {
		raw := []byte("GET / HTTP/1.1\r\n" + tc.fields + "\r\n")
		d, rows := sv.DissectHTTPParamsInto(raw, nil, &w)
		if len(rows) != len(tc.values) {
			t.Fatalf("got %d rows want %d", len(rows), len(tc.values))
		}
		bytes := 0
		for i, p := range d.Params {
			if p.Location != sv.LocHeader || p.Value != tc.values[i] {
				t.Fatalf("field %d width %d expected %d", i, len(p.Value), len(tc.values[i]))
			}
			bytes += len(p.Value)
			want := sv.EmbedPayload2xString(tc.values[i])
			for j, v := range want[:sv.Dim2xHasHTTPCtx] {
				if math.Float32bits(v) != math.Float32bits(p.Vec2x[j]) {
					t.Fatalf("header %d dim %d", i, j)
				}
			}
		}
		st := w.ScanStats()
		if st.InputFields != st.ProjectedFields || st.BatchedFields+st.ScalarFields != 0 || st.ProjectedBytes != bytes {
			t.Fatalf("input %d projected %d width %d want %d", st.InputFields, st.ProjectedFields, st.ProjectedBytes, bytes)
		}
	}
}
func TestHTTPHeaderOverflowColumns(t *testing.T) {
	var w sv.FlowWorkspace
	var h strings.Builder
	h.WriteString("GET / HTTP/1.1\r\n")
	for i := 0; i < 96; i++ {
		fmt.Fprintf(&h, "X-Font-%d: color %d\r\n", i, i)
	}
	h.WriteString("\r\n")
	d, _ := sv.DissectHTTPModelParamsInto([]byte(h.String()), nil, &w)
	s := w.ScanStats()
	if s.OverflowFields == 0 || s.InputFields != s.ProjectedFields || s.BatchedFields+s.ScalarFields != 0 {
		t.Fatalf("got %d inputs %d committed %d spilled", s.InputFields, s.ProjectedFields, s.OverflowFields)
	}
	for i, p := range d.Params {
		if p.Vec2x.ToPVec() != sv.EmbedPayload2xString(p.Value).ToPVec() {
			t.Fatalf("promoted row %d", i)
		}
	}
}
