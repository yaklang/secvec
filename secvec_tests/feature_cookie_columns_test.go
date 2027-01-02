//go:build secvec_accuracy_wip

package secvec_tests

import (
	"fmt"
	"math"
	"strings"
	"testing"

	sv "github.com/yaklang/secvec"
)

func TestCookieParameterColumns(t *testing.T) {
	var w sv.FlowWorkspace
	for _, tc := range []struct {
		wire   string
		values []string
	}{
		{"palette=stone.gray; volume=4.3; place=blue+sky", []string{"stone.gray", "4.3", "blue+sky"}},
		{"a=milk%20and%20tea; a=one=two  ; b=red, yellow", []string{"milk%20and%20tea", "one=two", "red, yellow"}},
		{"palette=autumn; prototype=blue.sky; palette=cyan", []string{"autumn", "prototype=blue.sky", "cyan"}},
		{"flag; =orphan; x=  bright  green \t; x=50%7; x=; bare", []string{"  bright  green", "50%7", ""}},
		{"text=" + strings.Repeat("ab", 1700) + "; key=" + strings.Repeat("w", 2048), []string{strings.Repeat("ab", 1700), strings.Repeat("w", 2048)}},
	} {
		for _, model := range []bool{false, true} {
			api := sv.DissectHTTPParamsWithFacts
			if model {
				api = sv.DissectHTTPModelParamsWithFacts
			}
			msg, rows, inputs := api([]byte("GET /catalog HTTP/1.1\r\nCookie: "+tc.wire+"\r\n\r\n"), nil, &w)
			stats := w.ScanStats()
			if len(rows) != len(tc.values) || len(inputs) != len(rows) {
				t.Fatalf("rows=%d inputs=%d want=%d", len(rows), len(inputs), len(tc.values))
			}
			width := 0
			for i, raw := range tc.values {
				var row sv.HTTPParamVector
				if !inputs[i].ProjectInto(&row) || row != rows[i] {
					t.Fatal("missing parameter", i)
				}
				if !model {
					want := sv.EmbedPayload2xString(raw)
					for j, y := range want[:sv.Dim2xHasHTTPCtx] {
						if math.Float32bits(y) != math.Float32bits(msg.Params[i].Vec2x[j]) {
							t.Fatalf("public occurrence=%d width=%d dim=%d", i, len(raw), j)
						}
					}
				}
				width += len(raw)
			}
			if stats.ProjectedFields != len(rows) || stats.BatchedFields != 0 || stats.ScalarFields != 0 || stats.ProjectedBytes != width || stats.PayloadBytes != width {
				t.Fatalf("cookie occurrences=%d committed=%d submitted=%d scalar=%d bytes=%d/%d", len(rows), stats.ProjectedFields, stats.BatchedFields, stats.ScalarFields, stats.ProjectedBytes, width)
			}
		}
	}
}
func TestCookieParameterOverflow(t *testing.T) {
	var b strings.Builder
	b.WriteString("GET /catalog HTTP/1.1\r\nCookie: ")
	for i := 0; i < 106; i++ {
		fmt.Fprintf(&b, "theme%d=week.%d@team; ", i, i)
	}
	b.WriteString("\r\n\r\n")
	var w sv.FlowWorkspace
	msg, rows := sv.DissectHTTPParamsInto([]byte(b.String()), nil, &w)
	st := w.ScanStats()
	if len(rows) != len(msg.Params) || st.OverflowFields == 0 || st.InputFields != st.ProjectedFields || st.BatchedFields+st.ScalarFields != 0 {
		t.Fatal(len(rows), st.OverflowFields, st.FilteredCookies, st.InputFields, st.ProjectedFields, st.BatchedFields, st.ScalarFields)
	}
	for i, f := range msg.Params {
		want := sv.EmbedPayload2xString(f.Value)
		for d, y := range want[:sv.Dim2xHasHTTPCtx] {
			if math.Float32bits(f.Vec2x[d]) != math.Float32bits(y) {
				t.Fatal("wrong promoted candidate", i, d)
			}
		}
	}
}
