//go:build secvec_training && minirehs_regions

package main

import (
	"bytes"
	"encoding/binary"
	"net/url"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
)

func TestScriptSuffixes(t *testing.T) {
	const src = `book.render(lookup("title"), "label", [1,2], 42);`
	req := "GET /?q=" + url.QueryEscape(src) + " HTTP/1.1\r\n\r\n"
	if err := exportSet("http", "all", 0, false, setOptions{script: true}, framed(req), new(bytes.Buffer)); err == nil {
		t.Fatal("implicit suffix")
	}
	for _, mode := range []string{"payload", "http"} {
		var before, after bytes.Buffer
		var header [2]setHeader
		for i, out := range []*bytes.Buffer{&before, &after} {
			o := setOptions{script: i == 1, markup: true, sqlRoles: true}
			input := src
			if mode == "http" {
				o.size = 3
				o.fieldProfile = true
				input = req
			}
			if err := exportSet(mode, "all", ragel.SyntaxAll, true, o, framed(input), out); err != nil {
				t.Fatal(err)
			}
			tag := string(out.Next(8))
			if mode == "http" {
				if tag != "SVSK0001" {
					t.Fatal(tag)
				}
				readSet(t, out, &header[i])
			} else if tag != ([2]string{"SVSP0028", "SVSP0060"})[i] {
				t.Fatal(tag)
			}
		}
		samePrefix := func(n int) {
			t.Helper()
			if before.Len() < n || after.Len() < n || !bytes.Equal(before.Next(n), after.Next(n)) {
				t.Fatal("existing observations changed", mode)
			}
		}
		if mode == "payload" {
			samePrefix(before.Len())
			var v payloadScript
			readSet(t, &after, &v)
			if v.Winner != v.Peak || v.Winner[7] != .5 || v.Winner[21] != .4 {
				t.Fatal("wrong script winner")
			}
		} else {
			want := header[0]
			want.Options |= 128
			want.SlotBytes += uint32(binary.Size(secvec.ScriptVector{}))
			if header[1] != want || want.Options != 243 {
				t.Fatal(header)
			}
			samePrefix(int(want.PrefixBytes) + 24)
			for j := range 3 {
				samePrefix(int(header[0].SlotBytes))
				var v secvec.ScriptVector
				readSet(t, &after, &v)
				if j == 0 && (v[7] != 0 || v[secvec.ScriptWidth+7] != .5 || v[secvec.ScriptWidth+21] != .4) || j > 0 && v != (secvec.ScriptVector{}) {
					t.Fatal("wrong script slot", j, v)
				}
			}
		}
		if before.Len()+after.Len() != 0 {
			t.Fatal("trailing bytes", mode)
		}
	}
}
