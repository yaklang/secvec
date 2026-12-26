//go:build minirehs_regions

package secvec

import (
	"bytes"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func TestProjectionBelongsToSingleHTTPField(t *testing.T) {
	var w HTTPRegionWorkspace
	var fields [2]httpFieldMeta
	for i, s := range []string{"a+b%2Bc", "100%25", "%00", "%E4%B8%AD", "%C0", "a%2", "a%00b", "a%25+%2B", "%E2%80%8B", "case%45%2b", ""} {
		raw := []byte(s)
		st := &ragel.StreamStats{BytesTotal: len(raw), RawByteMask: computeBytePresenceMask(raw)}
		for _, form := range []bool{false, true, true, false} {
			v := w.fieldViews(&fields[i&1])
			var tmp [128]byte
			for _, text := range []bool{i&1 == 0, i&1 != 0} {
				got, m, ok := v.percent(raw, st, nil, form, text)
				var want []byte
				var expected bool
				if text {
					want, expected = singlePercentDecodeUTF8(raw, form, tmp[:0])
				} else {
					want, expected = singlePercentDecodeKeepNul(raw, form, tmp[:0])
				}
				var mask [4]uint64
				for _, c := range want {
					mask[c>>6] |= 1 << (c & 63)
				}
				if ok != expected || !bytes.Equal(want, got) || m != mask {
					t.Fatalf("input %d form=%t text=%t", i, form, text)
				}
			}
		}
	}
	w.releaseInput()
	if w.projectionSlot != nil || w.projections.proved || w.projections.used != [2]int{} {
		t.Fatal("projection survived input release")
	}
	for _, b := range w.projections.output {
		for _, c := range b {
			if c != 0 {
				t.Fatal("decoded byte retained")
			}
		}
	}
}

func TestProjectionSteadyState(t *testing.T) {
	var v fieldProjections
	raw := []byte("Section+3%2E2%3A+example")
	if n := testing.AllocsPerRun(200, func() {
		v.reset()
		v.percent(raw, nil, nil, true, false)
		b, _, ok := v.percent(raw, nil, nil, true, true)
		if !ok || string(b) != "Section 3.2: example" {
			t.Fatal("invalid shared view")
		}
	}); n != 0 {
		t.Fatalf("allocs = %v", n)
	}
}
