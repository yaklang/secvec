package secvec_tests

import (
	"bytes"
	"math"

	"testing"

	"github.com/yaklang/secvec"
)

func TestNormalizedContentModelIntegrity(t *testing.T) {
	contentWeights := contentAsset(t, "content_v2.svc")
	normalizedWeights := contentAsset(t, "content_normalized.svc")
	probe := secvec.NormalizedContentVector{0: .2}
	if _, err := probe.Scores(); err != nil {
		t.Fatal(err)
	}
	b := bytes.Clone(normalizedWeights)
	b[len(b)-1] ^= 1
	for _, bad := range [][]byte{nil, contentWeights, b, b[:len(b)-1]} {
		if err := secvec.ValidateNormalizedClassifier(bad); err == nil {
			t.Fatal("accepted invalid normalized content model")
		}
	}
	if _, err := secvec.DecodeContentClassifier(normalizedWeights); err == nil {
		t.Fatal("accepted normalized weights as a raw classifier")
	}
	var v secvec.NormalizedContentVector
	v[0] = .2
	for _, x := range []float32{-1, 1.1, float32(math.NaN()), float32(math.Inf(1))} {
		v[39] = x
		if _, err := v.Scores(); err == nil {
			t.Fatal("accepted invalid normalized coordinate")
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
