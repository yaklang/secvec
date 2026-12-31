package secvec

import (
	"bytes"
	"github.com/yaklang/minirehs/ragel"
	"testing"
)

func TestOctetTrackHandoff(t *testing.T) {
	var v fieldProjections
	r := contractActions(t, false, contractColumnOptions())
	var short [512]byte
	var wide [4096]byte
	var nested [1024]byte
	for j := 0; j < 18; j++ {
		first := append(bytes.Repeat([]byte("a"), 503+j), []byte("\\\\u0041\\n")...)
		first = append(first, bytes.Repeat([]byte("x"), 600-len(first))...)
		second := bytes.Repeat([]byte("b"), len(first))
		// NUL normalization preserves length here. The complete tracks
		// must independently own their spelling even at the same width.
		wire := bytes.Repeat([]byte("a"), len(first))
		wire[0] = 0
		contractTracks(t, r, wire, func(a ragel.FlowActions, norm []byte) {
			F := contractLiterals(a, ragel.TrackRaw, len(first))
			D := contractLiterals(a, ragel.TrackDecoded, len(second))
			if !F.known || !D.known || F.source == D.source || len(norm) != len(first) || norm[0] != ' ' ||
				contractLiterals(a, ragel.TrackRaw, len(first)-1).known ||
				contractLiterals(a, ragel.TrackDecoded, len(second)-1).known {
				t.Fatalf("incorrect scan ownership, raw=%v decoded=%v normalized=%d", F.known, D.known, len(norm))
			}
		})
		// Exercise the two independent octet tracks with deliberately
		// different byte sequences and alternating destination bounds.
		rawTrack, decodedTrack := &v.octets[0], &v.octets[1]
		if rawTrack == decodedTrack {
			t.Fatal("aliased octet tracks")
		}
		for _, window := range [][]byte{wide[:], short[:]} {
			if j%2 == 0 {
				if len(window) == 512 {
					window = wide[:]
				} else {
					window = short[:]
				}
			}
			got, mask := rawTrack.read(first, window, false)
			var scratch [4096]byte
			n, ref := unescapeJSONIntoStackBufMasked(first, scratch[:len(window)])
			if !bytes.Equal(got, scratch[:n]) || len(window) > 512 && mask != ref {
				t.Fatalf("bad primary prefix %d / %d", j, len(window))
			}
			layer, _ := rawTrack.read(got, nested[:min(len(window), len(nested))], true)
			n, _ = unescapeJSONIntoStackBufMasked(got, scratch[:min(len(window), len(nested))])
			if !bytes.Equal(layer, scratch[:n]) {
				t.Fatalf("second layer used data past the shorter view at offset %d", j)
			}
		}
		if got, _ := decodedTrack.read(second, wide[:], false); !bytes.Equal(got, second) {
			t.Fatal("normalized view reused raw facts")
		}
		if r, _ := rawTrack.first.Progress(); r != len(first) {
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
