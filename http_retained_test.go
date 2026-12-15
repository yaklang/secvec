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
	var keys scalarGramKeys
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
			p := pendingSpectrum{grams: &keys}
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
				p = pendingSpectrum{grams: &keys}
				if collectDecimalKeys(b, &untouched, &p) || untouched != (PVec2x{}) || p.n != 0 {
					t.Fatalf("accepted invalid byte at %d", i)
				}
				b[i] = save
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
