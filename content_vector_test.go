package secvec

import (
	"bytes"
	"math"
	"math/rand"
	"testing"
)

func TestContentDescribesRawRegion(t *testing.T) {
	if _, err := EmbedContent(nil); err == nil {
		t.Fatal("expected empty input error")
	}
	for _, tt := range []struct {
		s    string
		d    int
		want float32
	}{
		{"a", 17, 0}, {"ab", 17, 1}, {"ab", 16, .125}, {"aaab", 16, .10140976},
		{"汉字你好，A！", 5, 4. / 7}, {"汉字你好，A！", 10, 1. / 7}, {"café", 7, .25},
		{"HelloWorld", 32, .1}, {"a_b()", 35, .2}, {"SELECT name FROM books", 56, 1},
		{"\xff\x01", 1, 0}, {"\xff\x01", 80, .5}, {"100%20books", 88, 1},
		{"%61%61%61%61", 92, 0}, {"%61%61%61%61", 94, 1},
	} {
		v, err := EmbedContent([]byte(tt.s))
		if err != nil || math.Abs(float64(v[tt.d]-tt.want)) > 1e-5 {
			t.Errorf("case %q d%d = %v, want %v (error %v)", tt.s, tt.d, v[tt.d], tt.want, err)
		}
	}
	long := append([]byte("%61"), bytes.Repeat([]byte("a"), 70000)...)
	v, err := EmbedContent(long)
	if err != nil || v[89] != 1 || v[92] != 0 || v[94] != 0 || v[15] != 1 {
		t.Fatal("incorrect limited region", err)
	}
}

func TestContentCompactParity(t *testing.T) {
	e := getRulesEngine()
	w := e.acquireWorkspace()
	defer e.releaseWorkspace(w)
	rnd := rand.New(rand.NewSource(731))
	fragments := []string{"a%20b", "base64", "r2", "demo", "汉字", "𠀀", "λ", "café", "\t", "\r\n", ";", "&amp;", "%20", "%2b", "/help", "[document]", "\xff", "\\u00ff", "{}", ":", "𐍈", "🎵"}
	for i := 0; i < 320; i++ {
		var raw []byte
		count := 1 + rnd.Intn(100)
		for j := 0; j < count; j++ {
			raw = append(raw, fragments[rnd.Intn(len(fragments))]...)
		}
		full, err := EmbedContent(raw)
		if err != nil {
			t.Fatal(err)
		}
		opt := summaryStreamOptions(e, len(raw))
		if _, err := e.prog.ScanStream(raw, 0, opt, w.sc); err != nil {
			t.Fatal(err)
		}
		v := projectContent(e, w.sc, opt.MaxDecodeBytes)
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
	e := getRulesEngine()
	w := e.acquireWorkspace()
	defer e.releaseWorkspace(w)
	data := bytes.Repeat([]byte("Example. 这是测试 naïve fooBar := display(\"demo\");\n"), 20)
	for _, mode := range []string{"compact", "full"} {
		opt := summaryStreamOptions(e, len(data))
		if mode == "full" {
			opt.ContentMinBytes = 1
		}
		if _, err := e.prog.ScanStream(data, 0, opt, w.sc); err != nil {
			b.Fatal(err)
		}
		b.Run(mode, func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				if projectContent(e, w.sc, opt.MaxDecodeBytes)[0] == 0 {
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
		full, err := EmbedContent(raw)
		if err != nil {
			t.Fatal(err)
		}
		e := getRulesEngine()
		w := e.acquireWorkspace()
		defer e.releaseWorkspace(w)
		opt := summaryStreamOptions(e, len(raw))
		if _, err := e.prog.ScanStream(raw, 0, opt, w.sc); err != nil {
			t.Fatal(err)
		}
		v := projectContent(e, w.sc, opt.MaxDecodeBytes)
		for _, j := range compactContent {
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
