package secvec

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"hash"
	"math"
	"math/rand"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
)

func TestPackedSpectrumAgainstSignedRows(t *testing.T) {
	rng := rand.New(rand.NewSource(73))
	for _, total := range []int{0, 1, 2, 31, 127, 128, 254, 255, 256, 257, 8191, 65535} {
		for trial := 0; trial < 128; trial++ {
			var counts [36]int
			if trial < len(counts) {
				counts[trial] = total
			} else {
				for left := total; left > 0; {
					n := 1 + rng.Intn(left)
					counts[rng.Intn(len(counts))] += n
					left -= n
				}
			}
			var dst [TransitionDimCount]float32
			projectSyntaxSpectrum(&counts, total, nil, dst[:])
			for i, mask := range fieldplan.TransitionMasks() {
				sum := 0
				for j, n := range counts {
					if mask&(1<<j) != 0 {
						sum += n
					} else {
						sum -= n
					}
				}
				want := float32(min(1.0, max(-1.0, float64(sum)*(1.5/float64(max(total, 1))))))
				if math.Float32bits(dst[i]) != math.Float32bits(want) {
					t.Fatalf("total=%d trial=%d row=%d got=%g want=%g", total, trial, i, dst[i], want)
				}
			}
		}
	}
}

func TestScalarAndStreamingSketchBits(t *testing.T) {
	p := getRulesEngine().prog
	sc, err := p.NewScratch()
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Close()
	rng := rand.New(rand.NewSource(74))
	var raw [512]byte
	for n := 0; n <= len(raw); n++ {
		rng.Read(raw[:n])
		if _, err := p.ScanStream(raw[:n], 0, ragel.StreamOptions{EnableSketch12: true}, sc); err != nil {
			t.Fatal(err)
		}
		var v [SketchDimCount]float32
		fillNgramSketch12(raw[:n], &v)
		for i, x := range v {
			if math.Float32bits(x) != math.Float32bits(sc.Stats.RawSketch12[i]) {
				t.Fatalf("n=%d bucket=%d", n, i)
			}
		}
	}
}

func TestScalarProjectionBits(t *testing.T) {
	rng := rand.New(rand.NewSource(75))
	// Pin every float (including the zero coordinates) to the three
	// independent pre-fusion projections at be5763f. Use little-endian
	// words so the fixture is independent of host byte order.
	digest := [...]hash.Hash{sha256.New(), sha256.New(), sha256.New()}
	add := func(kind int, v PVec2x) {
		var buf [len(PVec2x{}) * 4]byte
		for i, x := range v {
			binary.LittleEndian.PutUint32(buf[i*4:], math.Float32bits(x))
		}
		digest[kind].Write(buf[:])
	}
	const letters = "-0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ_abcdefghijklmnopqrstuvwxyz"
	for trial := range 4096 {
		var raw []byte
		var v PVec2x
		switch trial % 3 {
		case 0:
			raw = make([]byte, 1+rng.Intn(24))
			for i := range raw {
				raw[i] = '0' + byte(rng.Intn(10))
			}
			if len(raw) > 1 && rng.Intn(3) != 0 {
				raw[0] = "+-"[rng.Intn(2)]
			}
			v = embedFastCleanNumeric(raw)
		case 1:
			const hex = "0123456789ABCDEFabcdef"
			raw = make([]byte, [...]int{32, 36, 40, 64}[rng.Intn(4)])
			for i := range raw {
				raw[i] = hex[rng.Intn(len(hex))]
			}
			if len(raw) == 36 {
				raw[8], raw[13], raw[18], raw[23] = '-', '-', '-', '-'
			}
			v = embedFastCleanUUIDOrHex(raw)
		default:
			raw = make([]byte, 1+rng.Intn(23))
			for i := range raw {
				raw[i] = letters[rng.Intn(len(letters))]
			}
			v = embedFastCleanAlphaIdent(raw)
			var freq [128]int
			for _, c := range raw {
				freq[c]++
			}
			var sum float64
			for _, count := range freq {
				if count > 1 {
					sum += entropyCLog2CLUT[count]
				}
			}
			want := clamp01((entropyLog2LUT[len(raw)] - sum/float64(len(raw))) / 8)
			if math.Float32bits(want) != math.Float32bits(v[DimShannonEntropy]) {
				t.Fatalf("trial=%d entropy %g want %g", trial, v[DimShannonEntropy], want)
			}
		}
		add(trial%3, v)
		if v[DimPayloadLenLog] != clamp01(math.Log1p(float64(len(raw)))/math.Log1p(4096)) {
			t.Fatalf("trial=%d length", trial)
		}
		var counts [36]int
		for i := 1; i < len(raw); i++ {
			counts[6*syntaxRoleLUT[raw[i-1]]+syntaxRoleLUT[raw[i]]]++
		}
		var want [TransitionDimCount]float32
		projectSyntaxSpectrum(&counts, len(raw)-1, nil, want[:])
		for k, x := range want {
			if math.Float32bits(x) != math.Float32bits(v[TransitionDimStart+k]) {
				t.Fatalf("trial=%d projection %d", trial, k)
			}
		}
	}
	for _, s := range []string{"0", "+1", "-7", "000000000000000000000000"} {
		add(0, embedFastCleanNumeric([]byte(s)))
	}
	for _, s := range []string{"0aAaAaAaAaAaAaAaAaAaAaAaAaAaAaAa", "111111111111111111111111111111110123456789abcdef0123456789ABCDEF"} {
		add(1, embedFastCleanUUIDOrHex([]byte(s)))
	}
	for _, s := range []string{"a", "B_", "TrUe", "fALSe", "abc-___1", "abcD1234EfgH", "aa12121212121212"} {
		add(2, embedFastCleanAlphaIdent([]byte(s)))
	}
	for kind, want := range [...]string{
		"1b84431e981d284c3d1a33d57e5e27de0606c6d2fb1b70833949e81a83d352d4",
		"4d221a610137ecd64990d2d7fd1353221a24c511fa0ee60eb63348c2c9e70016",
		"9b4a38294550c3352846ec9518b53a08688759e42de035f7c938a056398d81a8",
	} {
		sum := digest[kind].Sum(nil)
		if hex.EncodeToString(sum) != want {
			t.Errorf("scalar path %d produced %x, want %s", kind, sum, want)
		}
	}
}

func TestEntropyMaskedAtCountBoundaries(t *testing.T) {
	rng := rand.New(rand.NewSource(91))
	for _, n := range []int{0, 1, 2, 24, 64, 255, 256, 4094, 4095, 4096, 4097, 65535} {
		for _, width := range []int{1, 2, 8, 256} {
			var freq [256]uint16
			var mask [4]uint64
			for i := 0; i < n; i++ {
				b := uint8(255 - rng.Intn(width)*193)
				freq[b]++
				mask[b>>6] |= 1 << (b & 63)
			}
			got, want := shannonEntropyMasked(&freq, &mask, n), shannonEntropy(&freq, n)
			if math.Float64bits(got) != math.Float64bits(want) {
				t.Fatalf("total=%d alphabet=%d entropy %g want %g", n, width, got, want)
			}
		}
	}
}

func TestRawHistogramEntropyUsesCompleteSpan(t *testing.T) {
	b := ragel.NewBuilder()
	b.RuleFlag(b.Flag("piece"), b.Lit("piece"))
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	r, err := p.NewRegionScanner()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	visit := func(_ int, data []byte, sc *ragel.Scratch) {
		for _, n := range []int{len(data), len(data) + 1} {
			got := rawHistogramEntropy(sc, n)
			want := shannonEntropy(&sc.Stats.Freq, n)
			if math.Float64bits(got) != math.Float64bits(want) {
				t.Fatalf("raw %d total %d got %.17g want %.17g", len(data), n, got, want)
			}
		}
	}
	opt := ragel.StreamOptions{CollectMorphology: true, EnableInlineDecode: true}
	if err := r.Begin(0, opt, ragel.RegionLimits{}, visit); err != nil {
		t.Fatal(err)
	}
	for _, n := range []int{1, 3, 31, 255, 256, 511, 512, 4096, 4097} {
		data := make([]byte, n)
		for i := range data {
			data[i] = byte((i*i + i/3) % 251)
		}
		if _, err := r.Push(n, data); err != nil {
			t.Fatal(err)
		}
	}
	if s, err := r.Finish(); err != nil || s.Scanned != 9 {
		t.Fatalf("finish %+v: %v", s, err)
	}
}
