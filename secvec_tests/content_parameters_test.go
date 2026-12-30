package secvec_tests

import (
	"math"
	"os"
	"testing"

	"github.com/yaklang/secvec"
)

func contentAsset(t testing.TB, name string) []byte {
	t.Helper()
	data, err := os.ReadFile("../assets/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func referenceContentSigmoid(x float64) float64 {
	if x >= 0 {
		return 1 / (1 + math.Exp(-x))
	}
	v := math.Exp(x)
	return v / (1 + v)
}

func TestContentClassifierOwnership(t *testing.T) {
	data := contentAsset(t, "content_v2.svc")
	c, err := secvec.DecodeContentClassifier(data)
	if err != nil {
		t.Fatal(err)
	}
	ref, err := secvec.ContentV2.Classifier()
	if err != nil {
		t.Fatal(err)
	}
	v, err := secvec.EmbedContent([]byte("A short note from the reader."))
	if err != nil {
		t.Fatal(err)
	}
	clear(data)
	if c.Project(&v) != ref.Project(&v) {
		t.Fatal("classifier retained source storage")
	}
	cols := secvec.ContentColumns()
	copyOf := cols
	cols[0] ^= 1
	if secvec.ContentColumns() != copyOf {
		t.Fatal("column ownership")
	}
	checked := 0
	for h := range c.Project(&v) {
		_, terms, active := c.Coefficients(secvec.ContentClass(h))
		if !active {
			continue
		}
		checked++
		orig := terms
		terms[0][0] += 1
		if _, again, ok := c.Coefficients(secvec.ContentClass(h)); !ok || again != orig {
			t.Fatal("coefficient ownership")
		}
	}
	if checked == 0 {
		t.Fatal("empty model")
	}
	if _, _, ok := c.Coefficients(255); ok {
		t.Fatal("bad class")
	}
	if err := secvec.ValidateNormalizedClassifier(contentAsset(t, "content_normalized.svc")); err != nil {
		t.Fatal(err)
	}
	if _, err := secvec.InspectPayloadContext(nil); err == nil {
		t.Fatal("invalid context accepted")
	}
}
