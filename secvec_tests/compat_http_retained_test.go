//go:build minirehs_regions

package secvec_tests

import (
	"math"
	"math/rand"

	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
)

func TestRetainedScalarGramKeys(t *testing.T) {
	rng := rand.New(rand.NewSource(146))
	var w secvec.RetainedProjection
	buf := ragel.NewSketchBuffer12(maxPendingRaw)
	for n := 5; n <= maxPendingScalar; n++ {
		buf.Reset()
		keys := buf.DeferRegionRawSketch12(n)
		if n > maxPendingDecimal {
			var v secvec.PVec2x
			p := secvec.ProjectionKeys{View: buf.View()}
			if collectDecimalKeys([]byte(strings.Repeat("1", n)), &v, &p) || v != (secvec.PVec2x{}) || p.Width != 0 {
				t.Fatalf("extended decimal gate at %d bytes", n)
			}
			if n != 32 && n != 36 && n != 40 && n != 64 {
				continue
			}
		}
		for trial := 0; trial < 256; trial++ {
			digits := []byte("0123456789")
			kind := cleanNumber
			if n > maxPendingDecimal {
				kind = cleanHex
				digits = []byte("0123456789abcdefABCDEF")
			} else if trial%3 == 0 && n <= 23 {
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
			if kind == cleanHex {
				if n == 36 {
					b[8], b[13], b[18], b[23] = '-', '-', '-', '-'
				} else {
					b[0] = '0'
				}
				if !hexTerminal(b) {
					t.Fatalf("invalid test value %q", b)
				}
			}
			var want, got secvec.PVec2x
			projectScalar(b, kind, &want)
			p := secvec.ProjectionKeys{View: buf.View()}
			if kind == cleanNumber && b[0] != '-' {
				if !collectDecimalKeys(b, &got, &p) {
					t.Fatalf("rejected %q", b)
				}
			} else {
				projectScalarCandidate(b, kind, &got, &p)
			}
			for j, x := range got[secvec.TransitionDimStart : secvec.SketchDimStart+secvec.SketchDimCount] {
				if math.Float32bits(x) != 0 {
					t.Fatalf("early feature %d", j+secvec.TransitionDimStart)
				}
			}
			if !w.Keep(&got, nil, &p) {
				t.Fatal("lost keys")
			}
			var prefix [88]float32
			copy(prefix[:], got[:88])
			clear(keys[:])
			w.Finish(&prefix)
			if w != (secvec.RetainedProjection{}) {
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
				var untouched secvec.PVec2x
				p = secvec.ProjectionKeys{View: buf.View()}
				if collectDecimalKeys(b, &untouched, &p) || untouched != (secvec.PVec2x{}) || p.Width != 0 {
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
	plan, err := (secvec.PayloadActionOptions{Sketch12: true}).Compile()
	if err != nil {
		t.Fatal(err)
	}
	sc, err := plan.NewClosedActions(false)
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Close()
	var w secvec.RetainedProjection
	receiver := ragel.NewSketchBuffer12(maxPendingRaw)
	rng := rand.New(rand.NewSource(1023))
	for n := 4; n <= maxPendingRaw+1; n++ {
		receiver.Reset()
		keys := receiver.DeferRegionRawSketch12(n)
		if n < 5 || n > maxPendingRaw {
			if keys != nil || receiver.View().Width() != 0 {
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
			stats := eagerProjectionStats(t, sc, raw)
			var key uint32
			for i, c := range raw {
				key = key<<8 | uint32(referenceLowerByte(c))
				if i >= 2 {
					keys[i-2] = key
				}
			}
			p := secvec.ProjectionKeys{Width: n, View: receiver.View()}
			var v secvec.PVec2x
			var st ragel.StreamStats
			st.Trans[1] = n - 1
			saved := w.Keep(&v, &st, &p)
			if saved != (n <= 504) {
				t.Fatalf("unexpected retention at %d", n)
			}
			if !saved {
				p.Finish(&v, &st)
			}
			var out [88]float32
			copy(out[:], v[:])
			clear(keys)
			if saved {
				w.Finish(&out)
			}
			if w != (secvec.RetainedProjection{}) {
				t.Fatal("stale slot")
			}
			for i, x := range stats.RawSketch12 {
				if math.Float32bits(x) != math.Float32bits(out[secvec.SketchDimStart+i]) {
					t.Fatalf("length %d trial %d sketch %d changed", n, j, i)
				}
			}
		}
	}
}

// A normalized transfer reuses the raw lane after raw EOF. Verify that
// ranking, slot reuse and a simultaneous base64 sketch keep the same view.
func TestRetainedNormalizedGramKeys(t *testing.T) {
	var w secvec.RetainedProjection
	r := ragel.NewSketchBuffer12(maxPendingRaw)
	rng := rand.New(rand.NewSource(7823))
	for _, n := range []int{3, 4, 31, 63, 125, 126, 127, 128, 129, 254, 255, 256, 257, maxPendingRaw - 2} {
		buf := make([]byte, n)
		rng.Read(buf)
		for _, merge := range []bool{false, true} {
			r.Reset()
			raw := r.DeferRegionRawSketch12(n + 2)
			if r.View().Decoded() || r.DeferRegionNormSketch12(2) != nil || r.DeferRegionNormSketch12(n+3) != nil {
				t.Fatal("invalid transfer or stale receiver")
			}
			keys := r.DeferRegionNormSketch12(n)
			if len(keys) != n-2 || &raw[0] != &keys[0] || !r.View().Decoded() {
				t.Fatalf("transfer of %d bytes", n)
			}
			var k uint32
			for i, c := range buf {
				k = k<<8 | uint32(referenceLowerByte(c))
				if i >= 2 {
					keys[i-2] = k
				}
			}
			var st ragel.StreamStats
			st.Trans[1] = n + 1
			st.B64Sketch12[3], st.B64Sketch12[6] = 0.1, -0.5
			var got, want secvec.PVec2x
			p := secvec.ProjectionKeys{Width: n + 2, Normalized: true, View: r.View(), Merge: merge}
			saved := w.Keep(&got, &st, &p)
			if saved != (!merge && n+2 <= 504) {
				t.Fatalf("unexpected retention at %d, merge %v", n, merge)
			}
			if !saved {
				p.Finish(&got, &st)
			}
			clear(raw)
			r.Reset()
			if saved {
				w.Finish((*[88]float32)(got[:]))
			}
			st.NormSketch12 = referenceSketch12(buf)
			ref := secvec.ProjectionKeys{Width: n + 2, Normalized: true, Merge: merge}
			ref.Finish(&want, &st)
			for i, x := range want {
				if math.Float32bits(x) != math.Float32bits(got[i]) {
					t.Fatalf("length %d merge %v dim %d got %v want %v", n, merge, i, got[i], x)
				}
			}
		}
	}
}

func TestPackedRegionGramProjection(t *testing.T) {
	// A final partial word overlaps the preceding word. Compare every
	// sketch bit to the eager scanner, including invalid UTF-8 bytes.
	plan, err := (secvec.PayloadActionOptions{Sketch12: true}).Compile()
	if err != nil {
		t.Fatal(err)
	}
	sc, err := plan.NewClosedActions(false)
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Close()
	r := ragel.NewSketchBuffer12(maxPendingRaw)
	rng := rand.New(rand.NewSource(1729))
	for _, n := range []int{257, 258, 259, 260, 767, 768, 769, 770, 771, 772, 1023, 1024, 1025, maxPackedRegion - 3, maxPackedRegion - 2, maxPackedRegion - 1, maxPackedRegion} {
		r.Reset()
		words := r.DeferRegionPackedSketch12(n)
		if r.View().Decoded() || len(words) != (n+3)/4 {
			t.Fatalf("size %d invalid state", n)
		}
		raw := make([]byte, n)
		rng.Read(raw)
		stats := eagerProjectionStats(t, sc, raw)
		var k uint32
		for i, b := range raw {
			k = k<<8 | uint32(referenceLowerByte(b))
			words[i/4] = k
		}
		p := secvec.ProjectionKeys{Width: n, View: r.View()}
		var got secvec.PVec2x
		p.Finish(&got, &stats)
		for j, want := range stats.RawSketch12 {
			if math.Float32bits(got[secvec.SketchDimStart+j]) != math.Float32bits(want) {
				t.Fatalf("size %d, bin %d changed", n, j)
			}
		}
		if r.DeferRegionNormSketch12(n+1) != nil {
			t.Fatal("invalid replacement")
		}
		if v := r.DeferRegionNormSketch12(71); len(v) != 69 || !r.View().Decoded() || r.View().Packed() || &words[0] != &v[0] {
			t.Fatalf("size %d stale key mode", n)
		}
	}
	r.Reset()
	if r.DeferRegionPackedSketch12(maxPackedRegion+1) != nil || r.View().Packed() || r.View().Width() != 0 || r.View().Decoded() {
		t.Fatal("out-of-range transfer")
	}
}

// Ranking owns the packed view, including the length of its partial
// last word. The transition denominator still counts raw input bytes.
func TestRetainedCompactGramViews(t *testing.T) {
	var w secvec.RetainedProjection
	r := ragel.NewSketchBuffer12(maxPendingRaw)
	rng := rand.New(rand.NewSource(1197))
	for n := 5; n <= 256; n++ {
		src := make([]byte, n)
		rng.Read(src)
		for _, normalized := range []bool{false, true} {
			r.Reset()
			if r.DeferRegionCompactSketch12(ragel.TrackDecoded, n) != nil ||
				r.DeferRegionPackedSketch12(n) != nil {
				t.Fatal("accepted a view without a raw transfer")
			}
			rawN := n
			if normalized {
				rawN += 2
			}
			raw := r.DeferRegionCompactSketch12(ragel.TrackRaw, rawN)
			if len(raw) != (rawN+3)/4 || r.DeferRegionCompactSketch12(ragel.TrackDecoded, rawN+1) != nil {
				t.Fatalf("invalid transfer of %d raw bytes", rawN)
			}
			keys := raw
			if normalized {
				keys = r.DeferRegionCompactSketch12(ragel.TrackDecoded, n)
			}
			if len(keys) != (n+3)/4 || &keys[0] != &raw[0] || r.View().Decoded() != normalized || !r.View().Packed() || r.View().Width() != n {
				t.Fatalf("incorrect ownership n=%d normalized=%t", n, normalized)
			}
			var k uint32
			for i, b := range src {
				k = k<<8 | uint32(referenceLowerByte(b))
				keys[i/4] = k
			}
			var st ragel.StreamStats
			st.Trans[3] = rawN - 1
			st.B64Sketch12[1], st.B64Sketch12[4] = 0.25, -0.5
			eager := st
			if normalized {
				eager.NormSketch12 = referenceSketch12(src)
			} else {
				eager.RawSketch12 = referenceSketch12(src)
			}
			for _, merge := range []bool{true, false} {
				var got, want secvec.PVec2x
				ref := secvec.ProjectionKeys{Width: rawN, Normalized: normalized, Merge: merge}
				p := ref
				p.View = r.View()
				saved := w.Keep(&got, &st, &p)
				if saved != (!merge && rawN <= 504) {
					t.Fatal("unexpected retention")
				}
				if saved {
					clear(raw)
					r.Reset()
					w.Finish((*[88]float32)(got[:]))
				} else {
					p.Finish(&got, &st)
				}
				ref.Finish(&want, &eager)
				for i := range want {
					if math.Float32bits(got[i]) != math.Float32bits(want[i]) {
						t.Fatalf("n=%d normalized=%t merge=%t dim=%d", n, normalized, merge, i)
					}
				}
			}
		}
	}
}

func BenchmarkRetainedSpectrum(b *testing.B) {
	for _, scalar := range []bool{true, false} {
		b.Run(map[bool]string{true: "scalar", false: "stream"}[scalar], func(b *testing.B) {
			var w secvec.RetainedProjection

			p := secvec.ProjectionKeys{Width: 32, Channels: 0x0102070905010402, Sketch: [secvec.SketchDimCount]int16{5, 12, 1, -3}}
			var st *ragel.StreamStats
			if !scalar {
				st = &ragel.StreamStats{BytesTotal: 32}
				st.Trans[5], st.Trans[11], st.Trans[17] = 8, 11, 12
				buf := ragel.NewSketchBuffer12(maxPendingRaw)
				buf.DeferRegionRawSketch12(32)
				p.View = buf.View()
			}
			var v secvec.PVec2x
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if !w.Keep(&v, st, &p) {
					b.Fatal("projection declined")
				}
				w.Finish((*[88]float32)(v[:]))
			}
		})
	}
}
