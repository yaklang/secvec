//go:build minirehs_regions

package secvec

import (
	"fmt"
	"math"
	"math/rand"
	"reflect"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/featureplan"
)

func TestRetainedScalarGramKeys(t *testing.T) {
	rng := rand.New(rand.NewSource(146))
	var w HTTPRegionWorkspace
	var keys rollingGramKeys
	for n := 5; n <= maxPendingScalar; n++ {
		for trial := 0; trial < 256; trial++ {
			digits := []byte("0123456789")
			kind := cleanNumber
			if trial%3 == 0 && n <= 23 {
				kind = cleanIdent
				digits = []byte("XqM_02-a")
			}
			b := make([]byte, n)
			for i := range b {
				b[i] = digits[rng.Intn(len(digits))]
			}
			if trial%5 == 0 && kind == cleanNumber {
				b[0] = '-'
			}
			var want, got PVec2x
			projectScalar(b, kind, &want)
			p := pendingSpectrum{grams: keys[:]}
			if kind == cleanNumber && b[0] != '-' {
				if !collectDecimalKeys(b, &got, &p) {
					t.Fatalf("rejected %q", b)
				}
			} else {
				projectScalarCandidate(b, kind, &got, &p)
			}
			for j, x := range got[TransitionDimStart : SketchDimStart+SketchDimCount] {
				if math.Float32bits(x) != 0 {
					t.Fatalf("early feature %d", j+TransitionDimStart)
				}
			}
			if !w.saveSpectrum(0, &got, nil, &p) {
				t.Fatal("lost keys")
			}
			var prefix [88]float32
			copy(prefix[:], got[:88])
			clear(keys[:])
			w.late[0].finish(&prefix)
			if w.late[0] != (retainedSpectrum{}) {
				t.Fatal("keys retained after finish")
			}
			for i, x := range prefix {
				if math.Float32bits(x) != math.Float32bits(want[i]) {
					t.Fatalf("%q dim %d got %g want %g", b, i, x, want[i])
				}
			}
			for i := range b {
				save := b[i]
				b[i] = 'x'
				var untouched PVec2x
				p = pendingSpectrum{grams: keys[:]}
				if collectDecimalKeys(b, &untouched, &p) || untouched != (PVec2x{}) || p.n != 0 {
					t.Fatalf("accepted invalid byte at %d", i)
				}
				b[i] = save
			}
		}
	}
}

func TestRetainedStreamGramKeys(t *testing.T) {
	// The ordinary scanner is the reference. Force every size, including
	// the 64-byte Go batch and the final four-gram at the upper bound.
	prog := getRulesEngine().prog
	sc, err := prog.NewScratch()
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Close()
	var w HTTPRegionWorkspace
	var receiver regionSketchKeys
	rng := rand.New(rand.NewSource(1023))
	for n := 4; n <= maxPendingRaw+1; n++ {
		receiver.Reset()
		keys := receiver.DeferRegionRawSketch12(n)
		if n < 5 || n > maxPendingRaw {
			if keys != nil || len(receiver.keys) != 0 {
				t.Fatal("accepted out-of-range transfer")
			}
			continue
		}
		raw := make([]byte, n)
		trials := 16
		if n > 128 {
			trials = 3
		}
		for j := 0; j < trials; j++ {
			rng.Read(raw)
			if _, err := prog.ScanStream(raw, 0, ragel.StreamOptions{EnableSketch12: true}, sc); err != nil {
				t.Fatal(err)
			}
			var key uint32
			for i, c := range raw {
				key = key<<8 | uint32(asciiLowerLUT[c])
				if i >= 2 {
					keys[i-2] = key
				}
			}
			p := pendingSpectrum{n: n, grams: receiver.keys}
			var v PVec2x
			var st ragel.StreamStats
			st.Trans[1] = n - 1
			saved := w.saveSpectrum(0, &v, &st, &p)
			if saved != (n <= 256) {
				t.Fatalf("unexpected retention at %d", n)
			}
			if !saved {
				p.finish(&v, &st)
			}
			var out [88]float32
			copy(out[:], v[:])
			clear(keys)
			if saved {
				w.late[0].finish(&out)
			}
			if w.late[0] != (retainedSpectrum{}) {
				t.Fatal("stale slot")
			}
			for i, x := range sc.Stats.RawSketch12 {
				if math.Float32bits(x) != math.Float32bits(out[SketchDimStart+i]) {
					t.Fatalf("length %d trial %d sketch %d changed", n, j, i)
				}
			}
		}
	}
}

func TestRetainedProjectionSlotReuse(t *testing.T) {
	m, cfg := multiDefaults(t)
	var lazy, eager HTTPRegionWorkspace
	defer lazy.Close()
	defer eager.Close()
	if err := eager.SetSelectionProbe(&HTTPSelectionProbe{Selection: ragel.RegionSelection{MaxK: 4}, Visit: func(HTTPSelectionSample) {}}); err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	b.WriteString("GET /?")
	for j := 0; j < 96; j++ {
		if j > 0 {
			b.WriteByte('&')
		}
		fmt.Fprintf(&b, "id%d=%018d", j, j*j*31)
	}
	base := b.String()
	const end = " HTTP/1.1\r\nHost: example.invalid\r\n\r\n"
	cases := [][]byte{
		[]byte(base + end),
		[]byte(base + strings.Repeat("&z=one%20two&z=abc123&z=alpha%00delta", 18) + end),
		[]byte("GET /?x=1" + end),
		[]byte(base + "&z=" + strings.Repeat("A", 255) + "&u=" + strings.Repeat("B", 256) + "&w=" + strings.Repeat("c", 257) + end),
	}
	b.Reset()
	b.WriteString("GET /?")
	for i := 0; i < 104; i++ {
		if i != 0 {
			b.WriteByte('&')
		}
		size := []int{5, 17, 24, 63, 64, 65, 95, 96, 127, 128, 129, 132, 22}[i%13]
		fmt.Fprintf(&b, "key%d=%s", i, strings.Repeat(fmt.Sprintf("Note.%02d-", i), size/8+1)[:size])
	}
	cases = append(cases, []byte(b.String()+strings.Repeat("&extra=blue%20please&x=Z3JlZW4gYmFza2V0IGxpc3Q=", 8)+end))
	// A small group of long Cookie values can use deferred keys. Cover
	// the slot, transition and transfer limits and interleave both views.
	b.Reset()
	b.WriteString("GET / HTTP/1.1\r\nHost: example.invalid\r\nCookie: ")
	for i, n := range []int{127, 128, 129, 255, 256, 257, 767, 768, 769} {
		if i > 0 {
			b.WriteString("; ")
		}
		token := []string{"word.123", "page%20x"}[i%2]
		fmt.Fprintf(&b, "p%d=%s", i, strings.Repeat(token, n/len(token)+1)[:n])
	}
	cases = append(cases, []byte(b.String()+"\r\n\r\n"))
	shared := cfg.Ranker
	for _, ranker := range []*HTTPRegionRanker{nil, shared} {
		cfg.Ranker = ranker
		for _, k := range []int{1, 4, 17, 3} {
			cfg.Selection = ragel.RegionSelection{MinK: k, MaxK: k}
			for j, raw := range cases {
				got, err := EmbedHTTPMultiInto(raw, cfg, &lazy)
				if err != nil {
					t.Fatal(err)
				}
				if j == 0 && ranker == nil && !featureplan.Eager && (!lazy.delayKeys || len(lazy.late) == 0) {
					t.Fatal("did not defer numeric keys")
				}
				if j == len(cases)-1 && k == 1 && !featureplan.Eager && !lazy.delayKeys {
					t.Fatal("long Cookie values were not deferred")
				}
				for i := range lazy.late {
					if lazy.late[i] != (retainedSpectrum{}) {
						t.Fatalf("stale slot %d", i)
					}
				}
				want, err := EmbedHTTPMultiInto(raw, cfg, &eager)
				if err != nil || !reflect.DeepEqual(got, want) {
					t.Fatalf("selection k=%d case=%d err=%v", k, j, err)
				}
				a, err := m.InspectValuesInto(raw, cfg, nil, &lazy)
				if err != nil {
					t.Fatal(err)
				}
				z, err := m.InspectValuesInto(raw, cfg, nil, &eager)
				if err != nil || !reflect.DeepEqual(a, z) {
					t.Fatalf("value k=%d case=%d err=%v", k, j, err)
				}
			}
		}
	}
}
