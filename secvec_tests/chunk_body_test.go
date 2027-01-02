package secvec_tests

import (
	"bytes"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
	"github.com/yaklang/secvec/plans"
)

func TestChunkObservationCompleteness(t *testing.T) {
	raw := []byte("2\r\nhi\r\n1\r\n!\r\n0\r\nX-Info: a\r\n\r\nnext")
	var positions []ragel.GrammarSpan
	var trailers int
	dst := make([]byte, 0, 4)
	v := plans.ReadChunks(raw, 4, &plans.ChunkObserver{
		Reserve: func(n int) []byte { return dst[:0:n] },
		Data:    func(s ragel.GrammarSpan) { positions = append(positions, s) },
		Trailer: func(h ragel.PropertyEvent) { trailers++ },
	})
	if !v.Available || !v.Facts.Complete || v.Limited || v.Partial || v.Micro != 2 || v.Consumed != len(raw)-4 || string(v.Prefix) != "hi!" || len(positions) != 2 || trailers != 1 || &v.Prefix[0] != &dst[:1][0] {
		t.Fatal("complete projection", v.Facts)
	}
	for _, s := range positions {
		if !bytes.Equal(v.Prefix[s.Start:s.End], raw[s.RawStart:s.RawEnd]) {
			t.Fatalf("data provenance %v", s)
		}
	}
	short := secvec.ObserveHTTPChunks([]byte("3\r\na"), 4, 64)
	if !short.Available || !short.Partial || short.Facts.Complete || short.Limited || short.Stats.Issues != secvec.HTTPChunkFraming {
		t.Fatal("short capture", short.Stats.Issues)
	}
	limited := secvec.ObserveHTTPChunks(raw, 2, 64)
	if !limited.Available || !limited.Partial || !limited.Limited || limited.Facts.Complete || limited.Stats.Issues != secvec.HTTPBodyDecodeLimit {
		t.Fatal("limited prefix", limited.Stats.Issues)
	}
	if !bytes.Equal(v.Prefix, []byte("hi!")) {
		t.Fatal("observation retained a sibling's buffer")
	}
}
