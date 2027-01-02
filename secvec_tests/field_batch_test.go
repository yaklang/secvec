//go:build minirehs_regions && secvec_accuracy_wip

package secvec_tests

import (
	sv "github.com/yaklang/secvec"
	"testing"
)

func TestProjectedFieldBatch(t *testing.T) {
	var w sv.FlowWorkspace
	for pass := 0; pass < 3; pass++ {
		for _, tc := range []struct {
			req      string
			expected []string
		}{
			{"GET /catalog?count=42&tint=mint&name=calendar HTTP/1.1\r\n\r\n", []string{"42", "mint", "calendar"}},
			{"GET /catalog?count=17&count=17&count=3 HTTP/1.1\r\n\r\n", []string{"17", "17", "3"}},
			{"POST /catalog HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 14\r\n\r\na=123&b=yellow", []string{"123", "yellow"}},
			{"GET /catalog HTTP/1.1\r\nCookie: a=17; b=yellow\r\n\r\n", []string{"17", "yellow"}},
			{"GET /catalog HTTP/1.1\r\n\r\n", nil},
		} {
			msg, rows := sv.DissectHTTPParamsInto([]byte(tc.req), nil, &w)
			st := w.ScanStats()
			if st.ProjectedFields != len(tc.expected) || len(msg.Params) != len(tc.expected) || len(rows) != len(tc.expected) || st.InputFields != st.ProjectedFields || st.PayloadBatches != 0 || st.BatchedFields != 0 {
				t.Fatalf("slots=%d direct=%d total=%d batches=%d expected=%d", len(msg.Params), st.ProjectedFields, st.InputFields, st.PayloadBatches, len(tc.expected))
			}
			width := 0
			for i, v := range tc.expected {
				width += len(v)
				raw := sv.EmbedPayload2xString(v)
				if msg.Params[i].Value != v {
					t.Fatal("incorrect order", i)
				}
				for j := 0; j < sv.Dim2xHasHTTPCtx; j++ {
					if rows[i][j] != raw[j] || msg.Params[i].Vec2x[j] != raw[j] {
						t.Fatalf("slot %d coordinate %d", i, j)
					}
				}
			}
			if width != st.ProjectedBytes || width != st.PayloadBytes {
				t.Fatal("stale projected row", width, st.ProjectedBytes, st.PayloadBytes)
			}
		}
	}
}
