//go:build minirehs_regions

package secvec

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"reflect"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
)

// Check both the fast short-field commit and the normal chunked delivery.
// Re-use the same session across all four provenance changes.
func TestCommittedExtentOrigins(t *testing.T) {
	var fields FieldSession
	cleartext := []byte("{\"one\":\"blue\",\"two\":\"morning\"}")
	for _, enc := range []bool{true, false} {
		for _, seg := range []bool{true, false} {
			var h, body bytes.Buffer
			h.WriteString("POST /update HTTP/1.1\r\nHost: example.invalid\r\nContent-Type: application/json\r\n")
			origin := ragel.PhysicalOrigin
			if seg {
				origin = ragel.JoinedOrigin
			}
			if enc {
				h.WriteString("Content-Encoding: gzip\r\n")
				origin = ragel.InflatedOrigin
				z := gzip.NewWriter(&body)
				z.Write(cleartext)
				z.Close()
			} else {
				body.Write(cleartext)
			}
			var wire bytes.Buffer
			if seg {
				h.WriteString("Transfer-Encoding: chunked\r\n\r\n")
				for k := 0; k < body.Len(); k += 5 {
					p := body.Bytes()[k:min(body.Len(), k+5)]
					fmt.Fprintf(&wire, "%x\r\n", len(p))
					wire.Write(p)
					wire.WriteString("\r\n")
				}
				wire.WriteString("0\r\n\r\n")
			} else {
				fmt.Fprintf(&h, "Content-Length: %d\r\n\r\n", body.Len())
				wire.Write(body.Bytes())
			}
			raw := append(h.Bytes(), wire.Bytes()...)
			var first []memberSignature
			for _, step := range []int{len(raw), 1, 3, 7} {
				var got []memberSignature
				err := fields.ResetHTTP(plans.FlowRequest, 0, func(f FieldResult) {
					if f.Identity.Part == plans.FlowJSONString {
						got = append(got, committedMember(&f))
					}
				})
				if err != nil {
					t.Fatal(err)
				}
				for i := 0; i < len(raw); i += step {
					k := min(i+step, len(raw))
					if n, e := fields.Feed(raw[i:k], k == len(raw)); e != nil || n != k-i {
						t.Fatalf("feed %v/%d %v", origin, n, e)
					}
				}
				ext := fields.session.cursor.Extent()
				if !ext.Open || !ext.Closed || ext.Short || ext.Status != 0 || ext.Start != h.Len() || ext.Output != len(cleartext) || ext.Input != body.Len() || ext.Segmented != seg || len(got) != 2 {
					t.Fatalf("step %d seg %t enc %t %+v fields %d", step, seg, enc, ext, len(got))
				}
				for j, str := range []string{"blue", "morning"} {
					f := got[j]
					at := bytes.Index(cleartext, []byte(str))
					if origin == ragel.PhysicalOrigin {
						at += h.Len()
					}
					if f.span != [2]int{at, at + len(str)} || f.id.Origin != origin {
						t.Fatalf("step %d field %d %v/%v want %v/%d", step, j, f.span, f.id.Origin, at, origin)
					}
				}
				if first == nil {
					first = got
				} else if !reflect.DeepEqual(first, got) {
					t.Fatalf("block split changed committed facts step=%d seg=%t enc=%t", step, seg, enc)
				}
			}
			clear(raw)
		}
	}
}
