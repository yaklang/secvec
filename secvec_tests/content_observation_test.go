package secvec_tests

import (
	"bytes"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
)

func referenceContentBit(b bool) float32 {
	if b {
		return 1
	}
	return 0
}

func TestContentObservationLifetime(t *testing.T) {
	var got secvec.ContentObservation
	for _, reader := range actionProfiles(t, secvec.PayloadActionOptions{InlineDecode: true, Morphology: true}) {
		var stale ragel.FlowActions
		raw := []byte("alpha%20beta")
		if err := reader.Scan(raw, func(a ragel.FlowActions) {
			stale = a
			if !got.Capture(a, secvec.ContentDecodeLimit) {
				t.Fatal("no result")
			}
		}); err != nil {
			t.Fatal(err)
		}
		saved := got.Views()
		if saved.Raw.Bytes != len(raw) || saved.NormalizedBytes != 10 {
			t.Fatalf("view lengths %d %d", saved.Raw.Bytes, saved.NormalizedBytes)
		}
		clear(raw)
		if err := reader.Scan([]byte("other"), func(ragel.FlowActions) {}); err != nil {
			t.Fatal(err)
		}
		if got.Views() != saved {
			t.Fatal("content depends on a borrowed lane")
		}
		if got.Capture(stale, secvec.ContentDecodeLimit) || got.Views() != (secvec.ContentViews{}) {
			t.Fatal("expired measurements retained")
		}
	}
	if err := got.Read([]byte("hi"), secvec.ContentOff, false); err == nil {
		t.Fatal("disabled mode")
	}
	if err := got.Read(nil, secvec.ContentDetailed, false); err == nil {
		t.Fatal("empty input")
	}
}

func TestContentObservationViews(t *testing.T) {
	for _, size := range []int{3, 511, 512, 513, 8191, 8192, 8193, 65536, 65537} {
		raw := bytes.Repeat([]byte("a%20z "), size/6+1)[:size]
		for _, mode := range []secvec.ContentMode{secvec.ContentCompact, secvec.ContentDetailed} {
			var x, y secvec.ContentObservation
			v, err := x.ReadDerived(raw, mode, false)
			if err != nil {
				t.Fatal(err)
			}
			if err := y.Read(raw, mode, true); err != nil {
				t.Fatal(err)
			}
			a, b := x.Views(), y.Views()
			if a != b || a.Raw.Bytes != size || a.Raw.Mode != mode || a.Incomplete != (size > secvec.ContentDecodeLimit) || a.Raw.Vector != x.Vector() {
				t.Fatalf("mode %d size %d", mode, size)
			}
			if !a.Incomplete && a.NormalizedBytes != len(v.Normalized) {
				t.Fatalf("decoded coverage %d", size)
			}
			if mode == secvec.ContentDetailed {
				want, err := secvec.EmbedContentViews(raw)
				if err != nil || a != want {
					t.Fatalf("embedded views %d %v", size, err)
				}
			}
		}
	}
}
