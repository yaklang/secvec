package secvec_tests

import (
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
