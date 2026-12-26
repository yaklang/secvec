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
	if w.projections.meta != nil || w.projections.used != [2]int{} {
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

func TestProjectionSharesJSONWithoutSharingPolicy(t *testing.T) {
	var w HTTPRegionWorkspace
	var fields [2]httpFieldMeta
	defer w.Close()
	for i, tc := range []struct {
		raw, decoded     string
		accepted, benign bool
	}{
		{`a\u002fb`, "a/b", true, true},
		{`a\u0062c`, "abc", true, false},
		{`a\u200bc`, "a\u200bc", true, false},
		{`a\u000ac`, "a\nc", true, false},
		{`a\nc`, "a\nc", true, true},
		{`a\fc`, "a\fc", true, false},
		{`a\uD800c`, "", false, false},
		{`text\`, "", false, false},
		{`te\\xt`, `te\xt`, true, true},
	} {
		raw := []byte(tc.raw)
		slot := w.fieldViews(&fields[i%2])
		var dst [64]byte
		for _, strict := range []bool{i%2 == 0, i%2 != 0, i%2 == 0} {
			data, ok := slot.json(raw, dst[:0], strict)
			if want := tc.accepted && (!strict || tc.benign); ok != want || ok && string(data) != tc.decoded || !ok && data != nil {
				t.Fatalf("case %d strict %v: accepted %v data %x", i, strict, ok, data)
			}
		}
		other := bytes.Repeat([]byte("r"), len(raw))
		if b, ok := slot.json(other, dst[:0], true); !ok || !bytes.Equal(b, other) {
			t.Fatal("unexpected projection on same-size subview")
		}
	}
	w.releaseInput()
	if w.projections.jsonSource != nil || w.projections.jsonUsed != 0 || w.projections.escaped != [3 * maxProofBytes]byte{} {
		t.Fatal("JSON field retained after request")
	}
}

func TestProjectionJSONSteadyState(t *testing.T) {
	var v fieldProjections
	b := []byte(`plain\u0020text`)
	if n := testing.AllocsPerRun(250, func() {
		v.reset()
		x, ok1 := v.json(b, nil, true)
		y, ok2 := v.json(b, nil, false)
		if !ok1 || !ok2 || string(x) != "plain text" || &x[0] != &y[0] {
			t.Fatal("JSON view not shared")
		}
	}); n != 0 {
		t.Fatalf("allocations = %g", n)
	}
}

func TestPercentLayerConsumptionOrder(t *testing.T) {
	var v fieldProjections
	defer v.release()
	for _, input := range []string{"k=One%2Btwo+Three", "X%00abc%41", "%00%00abc", "%43bad%zz", "%FE", "hello+%20", "Ab%0A%01", "%", "a%00\x00", "x%25y", "a%2E.file"} {
		b := []byte(input)
		var storage [192]byte
		for start := 0; start < 6; start++ {
			v.reset()
			for j := 0; j < 7; j++ {
				mode := (start + j) % 6
				form := mode >= 3
				var got []byte
				var mask [4]uint64
				var ok bool
				if mode%3 == 0 {
					got, mask, ok = v.container(b, form, storage[:])
				} else {
					got, mask, ok = v.percent(b, nil, nil, form, mode%3 == 1)
				}
				p := []*ragel.PercentPlan{containerPlan, uriTextPlan, uriProofPlan, formContainerPlan, formTextPlan, formProofPlan}[mode]
				var expected [4]uint64
				want, valid := p.Decode(storage[:0], b, &expected)
				if ok != valid || ok && (!bytes.Equal(got, want) || mask != expected) || !ok && (got != nil || mask != [4]uint64{}) {
					t.Fatalf("consumer %d order %d input %q", mode, start, input)
				}
			}
		}
	}
	v.release()
	for _, buf := range v.expanded {
		for _, c := range buf {
			if c != 0 {
				t.Fatal("expanded view retained")
			}
		}
	}
}
