package secvec_tests

import (
	"bytes"
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
	"github.com/yaklang/secvec/plans"
	"slices"
	"testing"
)

func TestCharsetProjectionBounds(t *testing.T) {
	requests := 0
	var work [64]byte
	opt := plans.CharsetOptions{Screen: true, Limit: 64, Offsets: true, Reserve: func(n int) []byte { requests++; return work[:0:n] }}
	original := []byte("k=𝑎+𝑏")
	v := opt.Read(original, "text/plain")
	if !v.Changed || v.Status != 0 || string(v.Body) != "k=a+b" || requests != 1 || !slices.Equal(v.RawOffsets, []int32{0, 1, 2, 6, 7, 11}) {
		t.Fatalf("view %v %v %d", v.Status, v.RawOffsets, requests)
	}
	single := []byte("k=𝑎")
	s := opt.Read(single, "text/plain")
	if s.Changed || s.RawOffsets != nil || requests != 1 || &s.Body[0] != &single[0] || !bytes.Equal(v.Body, []byte("k=a+b")) {
		t.Fatal("uncommitted transform reused scratch")
	}
	opt.Limit = 3
	d := opt.Read([]byte{0xfe, 0xff, 0xd8, 0x3d, 0xdc, 0xa1}, "text/plain")
	if body, c, i := secvec.ProjectHTTPText(d); !c || len(body) != 0 || i != secvec.HTTPBodyDecodeLimit || d.Status != ragel.Overflow {
		t.Fatalf("surrogate pair split %v", i)
	}
	opt.Limit = -1
	if d := opt.Read(single, "text/plain"); d.Status != ragel.Invalid || d.Changed || !bytes.Equal(d.Body, single) {
		t.Fatal("negative budget")
	}
}

func TestCharsetExternalAuthority(t *testing.T) {
	raw := []byte{0xb6, 0xe0}
	const ct = "text/plain; charset=gbk"
	opts := plans.CharsetOptions{Screen: true, Limit: 64}
	if v := opts.Read(raw, ct); v.Changed || v.Status != ragel.Invalid || !bytes.Equal(v.Body, raw) {
		t.Fatal("declared codec unavailable")
	}
	for _, n := range []int{-1, 7} {
		opts.Transcode = func(id plans.TextCodec, dst, src []byte) (int, ragel.GrammarStatus) {
			if id != plans.CodecGBK || len(dst) != 6 || len(src) != len(raw) {
				t.Fatal("codec arguments")
			}
			return n, 0
		}
		if v := opts.Read(raw, ct); v.Changed || v.Status != ragel.Invalid || !bytes.Equal(v.Body, raw) {
			t.Fatal("accepted invalid write count")
		}
	}
	opts.Transcode = secvec.TranscodeHTTPText
	if v := opts.Read(raw, ct); !v.Changed || v.Status != 0 || string(v.Body) != "多" {
		t.Fatal("declared text unavailable")
	}
}
