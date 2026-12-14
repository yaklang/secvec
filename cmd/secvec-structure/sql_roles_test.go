//go:build secvec_training && minirehs_regions

package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net/url"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
)

func TestSQLRoleSuffixes(t *testing.T) {
	const sql = "SELECT item FROM stock WHERE price >= 0.25 AND quantity=3"
	const sz = secvec.SQLRoleWidth
	req := "GET /?q=" + url.QueryEscape(sql) + " HTTP/1.1\r\n\r\n"
	if err := exportSet("http", "all", 0, false, setOptions{sqlRoles: true}, framed(req), new(bytes.Buffer)); err == nil {
		t.Fatal("implicit suffix")
	}
	for _, http := range []bool{false, true} {
		mode := "payload"
		content := sql
		if http {
			mode = "http"
			content = req
		}
		for i := range 4 {
			o := setOptions{footprint: i&1 != 0, markup: i&2 != 0}
			if http {
				o.size = 3
				o.fieldProfile = true
			}
			var first, next bytes.Buffer
			var head [2]setHeader
			for j, out := range []*bytes.Buffer{&first, &next} {
				o.sqlRoles = j != 0
				if err := exportSet(mode, "all", ragel.SyntaxAll, true, o, framed(content), out); err != nil {
					t.Fatal(err)
				}
				magic := string(out.Next(8))
				if http {
					if magic != "SVSK0001" {
						t.Fatal(magic)
					}
					readSet(t, out, &head[j])
				} else if magic != fmt.Sprintf("SVSP%04d", 4+4*i+16*j) {
					t.Fatal(magic)
				}
			}
			if http {
				want := head[0]
				want.Options |= 64
				want.SlotBytes += uint32(binary.Size(secvec.SQLRoleVector{}))
				if head[1] != want {
					t.Fatal(head)
				}
				n := int(want.PrefixBytes) + 24
				if !bytes.Equal(first.Next(n), next.Next(n)) {
					t.Fatal("HTTP prefix drift")
				}
				for j := range o.size {
					n := int(head[0].SlotBytes)
					if !bytes.Equal(first.Next(n), next.Next(n)) {
						t.Fatal("slot drift")
					}
					var v secvec.SQLRoleVector
					readSet(t, &next, &v)
					if j == 0 && (v[16] != 0 || v[sz+16] != 1 || v[sz+36] != .5) || j > 0 && v != (secvec.SQLRoleVector{}) {
						t.Fatal("mismatched slot", j, v)
					}
				}
			} else {
				n := first.Len()
				if !bytes.Equal(first.Next(n), next.Next(n)) {
					t.Fatal("payload drift")
				}
				var v payloadSQL
				readSet(t, &next, &v)
				if v.Winner != v.Peak || v.Winner[16] != 1 || v.Winner[36] != .5 {
					t.Fatal("payload roles")
				}
			}
			if first.Len()+next.Len() != 0 {
				t.Fatal("trailing bytes")
			}
		}
	}
}
