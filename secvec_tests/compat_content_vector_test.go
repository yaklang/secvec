package secvec_tests

import (
	"bytes"
	"math"
	"math/rand"
	"testing"

	"github.com/yaklang/secvec"
)

func TestContentCompactParity(t *testing.T) {
	var observation secvec.ContentObservation
	rnd := rand.New(rand.NewSource(731))
	fragments := []string{"a%20b", "base64", "r2", "demo", "汉字", "𠀀", "λ", "café", "\t", "\r\n", ";", "&amp;", "%20", "%2b", "/help", "[document]", "\xff", "\\u00ff", "{}", ":", "𐍈", "🎵"}
	for i := 0; i < 320; i++ {
		var raw []byte
		count := 1 + rnd.Intn(100)
		for j := 0; j < count; j++ {
			raw = append(raw, fragments[rnd.Intn(len(fragments))]...)
		}
		full, err := secvec.EmbedContent(raw)
		if err != nil {
			t.Fatal(err)
		}
		if err := observation.Read(raw, secvec.ContentCompact, false); err != nil {
			t.Fatal(err)
		}
		v := observation.Vector()
		for j, x := range full {
			if math.IsNaN(float64(x)) || x < -1.00001 || x > 1.00001 {
				t.Fatalf("bad value at %d: %v", j, x)
			}
			if j <= 4 || j == 8 || j == 9 || j >= 16 && j <= 24 || j == 26 || j == 29 || j == 30 || j >= 40 && j < 64 || j >= 72 && j < 92 {
				if v[j] != x {
					t.Fatalf("sample %d compact d%d = %v want %v", i, j, v[j], x)
				}
			}
		}
	}
}

func BenchmarkContentProjection(b *testing.B) {
	var observation secvec.ContentObservation
	data := bytes.Repeat([]byte("Example. 这是测试 naïve fooBar := display(\"demo\");\n"), 20)
	for _, mode := range []string{"compact", "full"} {
		profile := secvec.ContentCompact
		if mode == "full" {
			profile = secvec.ContentDetailed
		}
		if err := observation.Read(data, profile, false); err != nil {
			b.Fatal(err)
		}
		b.Run(mode, func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				if observation.Vector()[0] == 0 {
					b.Fatal("empty")
				}
			}
		})
	}
}

func FuzzContentProjection(f *testing.F) {
	for _, raw := range [][]byte{
		[]byte("A fox."),
		[]byte("Hello, 世界 / é / Κόσμε"),
		[]byte("a%20b&amp;\\x20\\u00ff"),
		[]byte("&#x1F310;"),
		[]byte("{{ n }}\n  // title"),
		bytes.Repeat([]byte{0xff, '\n', 'a', 'b', 0}, 257),
	} {
		f.Add(raw)
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) == 0 || len(raw) > 128<<10 {
			t.Skip()
		}
		full, err := secvec.EmbedContent(raw)
		if err != nil {
			t.Fatal(err)
		}
		var observation secvec.ContentObservation
		if err := observation.Read(raw, secvec.ContentCompact, false); err != nil {
			t.Fatal(err)
		}
		v := observation.Vector()
		for _, j := range secvec.ContentColumns() {
			if v[j] != full[j] {
				t.Fatalf("d%d diverged: %v vs %v", j, v[j], full[j])
			}
		}
		a, aerr := v.Scores()
		b, berr := full.Scores()
		if aerr != nil || berr != nil || a != b {
			t.Fatalf("score mismatch: %v %v, vector %v", aerr, berr, full)
		}
	})
}
