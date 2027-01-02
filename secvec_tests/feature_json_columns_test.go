//go:build secvec_accuracy_wip

package secvec_tests

import (
	"fmt"
	"math"
	"strings"
	"testing"

	sv "github.com/yaklang/secvec"
)

func TestJSONParameterColumns(t *testing.T) {
	var w sv.FlowWorkspace
	long := strings.Repeat("n", 81)
	series := []string{"12345678-1234-4234-8234-123456789abc", strings.Repeat("42a7", 8), strings.Repeat("69d3", 16), strings.Repeat("A7", 20)}
	keys := strings.Repeat("p", 65)
	type sample struct {
		body   string
		values []string
	}
	cases := []sample{
		{"{\"tone\":\"green\",\"scale\":1.02,\"list\":[true,\"e%20f\",null,false]}", []string{"green", "1.02", "true", "e%20f", "false"}},
		{"{\"tone\":\"\\u0067reen\",\"tone\":\"\\\"\",\"note\":\"a+b\"}", []string{"\\u0067reen", "\\\"", "a+b"}},
		{"{\"" + long + "\":\"" + long + "\",\"z\":{\"t\":[\"red\",\"red\",0]}}", []string{long, "red", "red", "0"}},
		{"{\"k\":\"a\",\"k\":\"\",\"n\":2.1e-3,\"u\":\"茶\"}", []string{"a", "", "2.1e-3", "茶"}},
	}
	cases = append(cases, sample{
		body: "{\"" + keys + "\":[\"" + strings.Join(series, "\",\"") + "\"]}", values: series,
	})
	for j, tc := range cases {
		for _, api := range []func([]byte, []byte, *sv.FlowWorkspace) (*sv.FlowDissection, []sv.HTTPParamVector){sv.DissectHTTPParamsInto, sv.DissectHTTPModelParamsInto} {
			req := []byte(fmt.Sprintf("POST / HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", len(tc.body), tc.body))
			d, rows := api(req, nil, &w)
			if len(rows) != len(d.Params) {
				t.Fatal("field count")
			}
			st := w.ScanStats()
			n, width := 0, 0
			for _, p := range d.Params {
				if p.Location != sv.LocBody {
					continue
				}
				if n >= len(tc.values) || p.Value != tc.values[n] {
					t.Fatalf("case %d source %d of %d width %d", j, n, len(tc.values), len(p.Value))
				}
				want := sv.EmbedPayload2xString(tc.values[n])
				for i, v := range want[:sv.Dim2xHasHTTPCtx] {
					if math.Float32bits(v) != math.Float32bits(p.Vec2x[i]) {
						t.Fatalf("case %d row %d D%d", j, n, i)
					}
				}
				width += len(p.Value)
				n++
			}
			if n != len(tc.values) || st.ProjectedFields < n || st.ProjectedBytes < width {
				t.Fatalf("case %d selected=%d expected=%d committed=%d/%d bytes=%d/%d", j, n, len(tc.values), st.ProjectedFields, st.InputFields, st.ProjectedBytes, width)
			}
		}
	}
}

func TestJSONParameterOverflowColumnIsolation(t *testing.T) {
	var w sv.FlowWorkspace
	for _, n := range []int{72, 1, 24, 25, 72, 0, 2} {
		var b strings.Builder
		b.WriteString("POST / HTTP/1.1\r\nContent-Type: application/json\r\n\r\n[")
		for i := 0; i < n; i++ {
			if i > 0 {
				b.WriteByte(',')
			}
			if i%2 == 0 {
				fmt.Fprintf(&b, "\"row.%d\"", i)
			} else {
				fmt.Fprint(&b, i)
			}
		}
		b.WriteByte(']')
		d, rows := sv.DissectHTTPModelParamsInto([]byte(b.String()), nil, &w)
		st := w.ScanStats()
		if n > 0 && (st.BatchedFields+st.ScalarFields != 0 || st.ProjectedFields != st.InputFields || st.OverflowFields != max(n-24, 0)) {
			t.Fatalf("%d fields: input=%d committed=%d batch=%d spill=%d", n, st.InputFields, st.ProjectedFields, st.BatchedFields, st.OverflowFields)
		}
		if len(rows) != len(d.Params) {
			t.Fatal("count")
		}
		for i, p := range d.Params {
			if p.Location != sv.LocBody {
				continue
			}
			want := sv.EmbedPayload2xString(p.Value)
			for j, x := range want[:sv.Dim2xHasHTTPCtx] {
				if math.Float32bits(p.Vec2x[j]) != math.Float32bits(x) {
					t.Fatalf("length %d row %d dim %d", n, i, j)
				}
			}
		}
	}
}
