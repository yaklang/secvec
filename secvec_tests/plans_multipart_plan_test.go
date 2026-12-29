package secvec_tests

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
)

func TestMultipartSubfields(t *testing.T) {
	body := "--spring\r\nX-Test: first\r\n\r\na\r\n--springtime\r\nb\r\n--spring\r\n\r\n2048\r\n--spring--\r\n"
	for _, ct := range []string{"multipart/form-data; boundary=spring", "multipart/mixed; k=\"a;b\"; BOUNDARY = \"spring\"; charset=utf-8"} {
		for _, plan := range []*ragel.MachinePlan{plans.Request(), plans.Response()} {
			first := "POST / HTTP/1.1"
			if plan == plans.Response() {
				first = "HTTP/1.1 200 OK"
			}
			wire := fmt.Sprintf("%s\r\nContent-Type: %s\r\nContent-Length: %d\r\n\r\n%s", first, ct, len(body), body)
			want := parse(t, plan, wire, 0)
			rows := want.values(plans.PartData)
			if want.status != 0 || len(rows) != 2 || len(want.values(plans.Body)) > 0 {
				t.Fatalf("expected two child fields got %d status=%d", len(rows), want.status)
			}
			for j, text := range []string{"a\r\n--springtime\r\nb", "2048"} {
				v := rows[j]
				if v.RawStart != offset+strings.Index(wire, text) || v.RawEnd != v.RawStart+len(text) || v.Raw.Bytes != len(text) {
					t.Fatalf("part %d [%d,%d)", j, v.RawStart, v.RawEnd)
				}
			}
			if rows[0].Scope.ID == 0 || rows[0].Scope.ID == rows[1].Scope.ID {
				t.Fatal("merged physical parts")
			}
			for k := -1; k <= len(wire); k++ {
				if r := parse(t, plan, wire, k); !reflect.DeepEqual(r, want) {
					t.Fatalf("changed body at cut %d", k)
				}
			}
		}
	}
}
