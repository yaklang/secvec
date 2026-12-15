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

func TestResourceSuffixes(t *testing.T) {
	const src = `<a href="https://docs.test/help">help</a>`
	req := "GET /?note=" + url.QueryEscape(src) + " HTTP/1.1\r\n\r\n"
	if err := exportSet("http", "all", 0, false, setOptions{resource: true}, framed(req), new(bytes.Buffer)); err == nil {
		t.Fatal("missing set size")
	}
	for _, mode := range []string{"payload", "http"} {
		var before, after bytes.Buffer
		var header [2]setHeader
		for i, dst := range []*bytes.Buffer{&before, &after} {
			opts := setOptions{resource: i == 1, markup: true, sqlRoles: true, script: true}
			input := src
			if mode == "http" {
				opts.size = 2
				opts.fieldProfile = true
				input = req
			}
			if err := exportSet(mode, "all", ragel.SyntaxAll, true, opts, framed(input), dst); err != nil {
				t.Fatal(err)
			}
			tag := string(dst.Next(8))
			if mode == "http" {
				if tag != "SVSK0001" {
					t.Fatal(tag)
				}
				readSet(t, dst, &header[i])
			} else if tag != ([2]string{"SVSP0060", "SVSP0124"})[i] {
				t.Fatal(tag)
			}
		}
		prefix := func(n int) {
			t.Helper()
			if before.Len() < n || after.Len() < n || !bytes.Equal(before.Next(n), after.Next(n)) {
				t.Fatal(mode, "existing observations changed")
			}
		}
		if mode == "payload" {
			prefix(before.Len())
			var v payloadResources
			readSet(t, &after, &v)
			if v.Winner != v.Peak || v.Winner[12] != 1 || v.Winner[35] != 1 {
				t.Fatal("missing reference")
			}
		} else {
			want := header[0]
			want.Options |= 256
			want.SlotBytes += uint32(binary.Size(secvec.ResourceVector{}))
			if header[1] != want || want.Options != 499 {
				t.Fatal(header)
			}
			prefix(int(want.PrefixBytes) + 24)
			for j := range 2 {
				prefix(int(header[0].SlotBytes))
				var v secvec.ResourceVector
				readSet(t, &after, &v)
				if j == 0 && (v[35] != 0 || v[secvec.ResourceWidth+35] != 1) || j > 0 && v != (secvec.ResourceVector{}) {
					t.Fatal("misplaced reference", j, v)
				}
			}
		}
		if before.Len()+after.Len() != 0 {
			t.Fatal("trailing data")
		}
	}
}
