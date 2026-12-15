//go:build secvec_training && minirehs_regions

package main

import (
	"bytes"
	"fmt"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
)

func TestMarkupPayloadSuffix(t *testing.T) {
	for i := 0; i < 8; i++ {
		o := setOptions{footprint: i&4 != 0}
		var first, next bytes.Buffer
		inner := ragel.SyntaxLanguage(0)
		if i&1 != 0 {
			inner = ragel.SyntaxAll
		}
		for j, out := range []*bytes.Buffer{&first, &next} {
			o.markup = j == 1
			if err := exportSet("payload", "all", inner, i&2 != 0, o, framed("<article><p>one</p><p>two</p></article>", ""), out); err != nil {
				t.Fatal(err)
			}
			if string(out.Next(8)) != fmt.Sprintf("SVSP%04d", 1+i+8*j) {
				t.Fatal("unexpected magic")
			}
		}
		n := first.Len() / 2
		for j := range 2 {
			if !bytes.Equal(first.Next(n), next.Next(n)) {
				t.Fatal("changed prefix")
			}
			var v payloadMarkup
			readSet(t, &next, &v)
			if v.Winner != v.Peak || (v.Winner[14] == 1) != (j == 0) || j == 1 && v != (payloadMarkup{}) {
				t.Fatal("stale payload markup")
			}
		}
		if first.Len()+next.Len() != 0 {
			t.Fatal("unexpected suffix")
		}
	}
}

func TestMarkupHTTPSuffix(t *testing.T) {
	const req = "GET /?q=%3Csection%3E%3Cp%3Eone%3C%2Fp%3E%3Cp%3Etwo%3C%2Fp%3E%3C%2Fsection%3E HTTP/1.1\r\n\r\n"
	if err := exportSet("http", "all", 0, false, setOptions{markup: true}, framed(req), new(bytes.Buffer)); err == nil {
		t.Fatal("implicit change to HTTP schema")
	}
	for i := range 4 {
		o := setOptions{size: 3, footprint: i&1 != 0, fieldProfile: i&2 != 0}
		var first, next bytes.Buffer
		var head [2]setHeader
		for j, out := range []*bytes.Buffer{&first, &next} {
			o.markup = j == 1
			if err := exportSet("http", "all", ragel.SyntaxAll, true, o, framed(req), out); err != nil {
				t.Fatal(err)
			}
			if string(out.Next(8)) != "SVSK0001" {
				t.Fatal("unexpected magic")
			}
			readSet(t, out, &head[j])
		}
		want := head[0]
		want.Options |= 32
		want.SlotBytes += 576
		n := int(want.PrefixBytes) + 24
		if head[1] != want || !bytes.Equal(first.Next(n), next.Next(n)) {
			t.Fatal("set schema changed", head)
		}
		for j := range o.size {
			n := int(head[0].SlotBytes)
			if !bytes.Equal(first.Next(n), next.Next(n)) {
				t.Fatal("slot drift")
			}
			var v secvec.MarkupVector
			readSet(t, &next, &v)
			if j == 0 && (v[4] != 0 || v[secvec.MarkupWidth+14] != 1) || j > 0 && v != (secvec.MarkupVector{}) {
				t.Fatal("wrong field projection", j, v)
			}
		}
		if first.Len()+next.Len() != 0 {
			t.Fatal("unexpected bytes")
		}
	}
}
