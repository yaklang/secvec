package secvec_tests

import (
	"crypto/sha256"
	"encoding/binary"
	"math"

	"testing"

	"github.com/yaklang/secvec"
)

func rankFixture(feature byte) []byte {
	le := binary.LittleEndian
	b := le.AppendUint16([]byte("SVPRNK01"), 184)
	b = le.AppendUint16(b, 1)
	for _, f := range []float64{.25, -.75, 0, 1.25} {
		b = le.AppendUint64(b, math.Float64bits(f))
	}
	b = append(b, 3, feature, 1, 2)
	b = le.AppendUint64(b, math.Float64bits(.5))
	for _, f := range []float64{-1, 1} {
		b = append(b, 255, 0, 0)
		b = le.AppendUint64(b, math.Float64bits(f))
	}
	digest := sha256.Sum256(b)
	return append(b, digest[:]...)
}

func TestPayloadRankFormat(t *testing.T) {
	paramAsset := httpParamAsset(t)
	b := rankFixture(88 + 92)
	m, err := secvec.DecodePayloadRankModel(b)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = secvec.DecodeHTTPParamModel(b); err == nil {
		t.Fatal("payload model accepted as HTTP")
	}
	b[0] ^= 1
	for _, bad := range [][]byte{nil, b, b[1:], rankFixture(184), paramAsset} {
		if v, err := secvec.DecodePayloadRankModel(bad); err == nil || v != nil {
			t.Fatal("accepted foreign, malformed or corrupt model")
		}
	}
	clear(b)
	for _, v := range []float32{.5, math.Nextafter32(.5, 1)} {
		var p secvec.PayloadRankSelection
		segment := secvec.PayloadStructure{Length: 1}
		segment.Structure.Sequence[92] = 1
		p.Observe(0, &segment)
		r, err := p.Score(0, m)
		if err != nil || !r.Available || r.Margin != 1.25 || r.Band != 3 || r.Score != 1/(1+math.Exp(-1.25)) {
			t.Fatalf("damaged model after clearing input: %+v %v", r, err)
		}
		m2, err := secvec.DecodePayloadRankModel(rankFixture(183))
		if err != nil {
			t.Fatal(err)
		}
		segment.Structure.Sequence[183-88] = v
		p.Observe(0, &segment)
		r, err = p.Score(0, m2)
		if err != nil || v == .5 && (r.Margin != -.75 || r.Band != 1) || v > .5 && (r.Margin != 1.25 || r.Band != 3) {
			t.Fatalf("wrong split or boundary: %+v %v", r, err)
		}
		segment.Structure.Sequence[92] = 0
		p.Observe(0, &segment)
		if _, err = p.Score(0, m2); err == nil {
			t.Fatal("accepted absent observation")
		}
	}
}

func TestPayloadRankRetainedWinners(t *testing.T) {
	m, err := secvec.DecodePayloadRankModel(rankFixture(87))
	if err != nil {
		t.Fatal(err)
	}
	var plain, source int
	var p secvec.PayloadRankSelection
	for i := 0; i < 7; i++ {
		x := secvec.PayloadStructure{Offset: i * 3, Length: 3}
		x.Lexical[87] = float32(i % 2)
		x.Lexical[88] = .25
		x.Structure.Sequence[92] = 1
		p.Observe(i, &x)
		if i == 1 {
			plain = i
		}
		if i == 4 {
			source = i
		}
		p.Retain(plain, source)
	}
	for _, j := range []int{1, 4} {
		r, err := p.Score(j, m)
		if err != nil || r.Offset != j*3 || (r.Margin > 0) != (j == 1) {
			t.Fatalf("candidate %d: %+v %v", j, r, err)
		}
	}
	if _, err := p.Score(5, m); err == nil {
		t.Fatal("scored unrelated segment")
	}
}
