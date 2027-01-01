package secvec_tests

import (
	"crypto/sha256"
	"encoding/binary"
	"math"

	"slices"
	"testing"

	"github.com/yaklang/secvec"
)

func TestHTTPParamModel(t *testing.T) {
	m, err := secvec.DefaultHTTPParamModel()
	if err != nil {
		t.Fatal(err)
	}
	if m.InputDim() != secvec.DimHTTPParamSketchStart {
		t.Fatalf("unexpected trained width %d", m.InputDim())
	}
	views := secvec.EmbedHTTPParams2x([]byte("GET /?page=42 HTTP/1.1\r\n\r\n"))
	v := views[0]
	pred := m.Predict(&v)
	if pred.Score <= 0 || pred.Score >= 1 || pred.IsAttack || pred.HighConfidence {
		t.Fatalf("ordinary field scored %+v", pred)
	}
	for i := m.InputDim(); i < len(v); i++ {
		v[i] = float32(i)
	}
	if m.Predict(&v) != pred {
		t.Fatal("ignored feature changed prediction")
	}
	if n := testing.AllocsPerRun(100, func() { _ = m.Predict(&v) }); n != 0 {
		t.Fatalf("field scoring allocated %g times", n)
	}
	if m.Predict(nil) != (secvec.HTTPParamPrediction{}) || new(secvec.HTTPParamModel).Predict(&v) != (secvec.HTTPParamPrediction{}) {
		t.Fatal("missing data produced evidence")
	}
}

func TestHTTPParamModelDecode(t *testing.T) {
	paramAsset := httpParamAsset(t)
	body := paramAsset[:len(paramAsset)-sha256.Size]
	for _, tc := range []struct {
		name   string
		mutate func([]byte) []byte
	}{
		{"magic", func(b []byte) []byte { b[0] = 0; return b }},
		{"width", func(b []byte) []byte { b[8] = 89; return b }},
		{"trees", func(b []byte) []byte { binary.LittleEndian.PutUint16(b[10:], 0); return b }},
		{"nonfinite", func(b []byte) []byte { binary.LittleEndian.PutUint64(b[12:], math.Float64bits(math.NaN())); return b }},
		{"cuts", func(b []byte) []byte { binary.LittleEndian.PutUint64(b[20:], math.Float64bits(100)); return b }},
		{"empty tree", func(b []byte) []byte { b[44] = 0; return b }},
		{"feature", func(b []byte) []byte { b[45] = b[8]; return b }},
		{"cycle", func(b []byte) []byte { b[46] = 0; return b }},
		{"outside", func(b []byte) []byte { b[47] = b[44]; return b }},
		{"alias", func(b []byte) []byte { b[46] = b[47]; return b }},
		{"truncated", func(b []byte) []byte { return b[:len(b)-1] }},
		{"tail", func(b []byte) []byte { return append(b, 0) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := tc.mutate(slices.Clone(body))
			sum := sha256.Sum256(b)
			if _, err := secvec.DecodeHTTPParamModel(append(b, sum[:]...)); err == nil {
				t.Fatal("accepted malformed model with valid checksum")
			}
		})
	}
	corrupt := slices.Clone(paramAsset)
	corrupt[len(corrupt)-1] ^= 1
	for _, bad := range [][]byte{nil, body[:43], corrupt} {
		if _, err := secvec.DecodeHTTPParamModel(bad); err == nil {
			t.Fatal("accepted bad model")
		}
	}
}
