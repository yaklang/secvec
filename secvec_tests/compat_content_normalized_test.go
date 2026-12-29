package secvec_tests

import (
	"bytes"
	"reflect"
	"testing"

	"github.com/yaklang/secvec"
)

func TestNormalizedContentViews(t *testing.T) {
	model, err := secvec.DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	raw := []byte("SELECT%20name%20FROM%20books%20WHERE%20id%3D1%3B")
	full, err := secvec.EmbedContentViews(raw)
	if err != nil || full.NormalizedBytes != len("select name from books where id=1;") || full.Incomplete || full.Layers == 0 {
		t.Fatal("missing decoder output", err, full.NormalizedBytes, full.Layers)
	}
	plain, err := secvec.EmbedContent(raw)
	if err != nil || plain != full.Raw.Vector {
		t.Fatal("legacy projection changed", err)
	}
	scores, err := full.Normalized.Scores()
	if err != nil || scores[secvec.ContentSQL] < .5 || full.Normalized[14] != 1 || full.Normalized[26] != 1 || full.Normalized[28] != 1 {
		t.Fatal("missing query features", scores[secvec.ContentSQL], err)
	}
	want, err := model.DetectPayload(raw)
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []secvec.ContentMode{secvec.ContentCompact, secvec.ContentDetailed} {
		count := 0
		got, err := model.DetectPayloadWithViews(raw, mode, func(off int, v secvec.ContentViews) {
			count++
			if off != 0 || v.Raw.Mode != mode || v.Normalized != full.Normalized || v.NormalizedBytes != full.NormalizedBytes || v.Incomplete {
				t.Fatal("segment differs from embedding")
			}
		})
		if err != nil || count != 1 || !reflect.DeepEqual(want, got) {
			t.Fatal("observation changed detection", err, count)
		}
	}
	if _, err := model.DetectPayloadWithViews(raw, secvec.ContentOff, func(int, secvec.ContentViews) {}); err == nil {
		t.Fatal("missing mode")
	}
	if _, err := model.DetectPayloadWithViews(raw, secvec.ContentCompact, nil); err == nil {
		t.Fatal("missing visitor")
	}
	for _, b := range [][]byte{[]byte("plain text"), bytes.Repeat(raw, 1000)} {
		p, err := secvec.EmbedContentViews(b)
		if err != nil || p.Incomplete != (len(b) > 8192) || p.NormalizedBytes != 0 || p.Normalized != (secvec.NormalizedContentVector{}) {
			t.Fatal("manufactured normalized view", err)
		}
		if _, err = p.Normalized.Scores(); err == nil {
			t.Fatal("scored unavailable view")
		}
	}
}

func BenchmarkNormalizedContentScores(b *testing.B) {
	p, err := secvec.EmbedContentViews([]byte("SELECT%20name%20FROM%20books%20WHERE%20id%3D1%3B"))
	if err != nil {
		b.Fatal(err)
	}
	if _, err = p.Normalized.Scores(); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := p.Normalized.Scores(); err != nil {
			b.Fatal(err)
		}
	}
}
