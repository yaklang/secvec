package secvec

import (
	"bytes"
	"github.com/yaklang/minirehs/ragel"
	"testing"
)

func TestOctetTrackHandoff(t *testing.T) {
	var v fieldProjections
	var sc ragel.Scratch
	var short [512]byte
	var wide [4096]byte
	var nested [1024]byte
	sc.Stats.BytesTotal = 600
	sc.Stats.NormLen = 600
	for j := 0; j < 18; j++ {
		first := append(bytes.Repeat([]byte("a"), 503+j), []byte("\\\\u0041\\n")...)
		first = append(first, bytes.Repeat([]byte("x"), 600-len(first))...)
		second := bytes.Repeat([]byte("b"), len(first))
		F := v.literals(&sc, ragel.TrackRaw, len(first))
		D := v.literals(&sc, ragel.TrackDecoded, len(second))
		if F.octets == nil || D.octets == nil || F.octets == D.octets || v.literals(&sc, ragel.TrackRaw, 599).octets != nil {
			t.Fatal("incorrect scan ownership")
		}
		for _, window := range [][]byte{wide[:], short[:]} {
			if j%2 == 0 {
				if len(window) == 512 {
					window = wide[:]
				} else {
					window = short[:]
				}
			}
			got, mask := F.octets.read(first, window, false)
			var scratch [4096]byte
			n, ref := unescapeJSONIntoStackBufMasked(first, scratch[:len(window)])
			if !bytes.Equal(got, scratch[:n]) || len(window) > 512 && mask != ref {
				t.Fatalf("bad primary prefix %d / %d", j, len(window))
			}
			layer, _ := F.octets.read(got, nested[:min(len(window), len(nested))], true)
			n, _ = unescapeJSONIntoStackBufMasked(got, scratch[:min(len(window), len(nested))])
			if !bytes.Equal(layer, scratch[:n]) {
				t.Fatalf("second layer used data past the shorter view at offset %d", j)
			}
		}
		if got, _ := D.octets.read(second, wide[:], false); !bytes.Equal(got, second) {
			t.Fatal("normalized view reused raw facts")
		}
		if r, _ := F.octets.first.Progress(); r != len(first) {
			t.Fatalf("incomplete primary %d", r)
		}
		v.reset()
	}
	v.release()
	for i := range v.octets {
		if v.octets[i] != (octetTrack{}) {
			t.Fatal("retained byte projection")
		}
	}
}
