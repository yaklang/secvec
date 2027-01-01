package secvec_tests

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"math"

	"testing"

	"github.com/yaklang/secvec"
)

func viewMember(feature uint16, bias float64) []byte {
	le := binary.LittleEndian
	b := le.AppendUint16([]byte("SVVROL01"), uint16(88+2*len(secvec.InterpretationVector{})))
	b = le.AppendUint16(b, 1)
	for _, v := range []float64{bias, -.5, 0, .5} {
		b = le.AppendUint64(b, math.Float64bits(v))
	}
	b = le.AppendUint16(append(b, 3), feature)
	b = le.AppendUint64(append(b, 1, 2), math.Float64bits(.5))
	for _, v := range []float64{-1, 1} {
		b = le.AppendUint16(b, 0xffff)
		b = le.AppendUint64(append(b, 0, 0), math.Float64bits(v))
	}
	return rankSeal(b)
}

func viewSet(data ...[]byte) []byte {
	b := roleSet(data...)
	copy(b, "SVVRNK01")
	return rankSeal(b[:len(b)-sha256.Size])
}

func TestPayloadViewFormat(t *testing.T) {
	for _, f := range []uint16{0, 87, 88, 254, 255, 256, 471, 472, 855} {
		b := viewSet(viewMember(f, -2), viewMember(f, 0), viewMember(f, 2))
		m, err := secvec.DecodePayloadViewRankModel(b)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = secvec.DecodePayloadRankModel(b); err == nil {
			t.Fatal("wrong model type")
		}
		clear(b)
		var x secvec.PayloadViewVector
		x[f] = .5
		if lo, hi, ok := m.Margins(&x); !ok || lo != -.5 || hi != -1.5 {
			t.Fatal(f, lo, hi)
		}
		x[f] = math.Nextafter32(.5, 1)
		if lo, hi, ok := m.Margins(&x); !ok || lo != 1.5 || hi != .5 {
			t.Fatal(f, lo, hi)
		}
	}
	a := viewMember(0, 0)
	b := viewSet(a)
	trailing := rankSeal(append(bytes.Clone(b[:len(b)-sha256.Size]), 0))
	b[len(b)-1] ^= 1
	a[12] ^= 1
	for _, bad := range [][]byte{nil, b, trailing, viewSet(), viewSet(a), viewSet(a, a), viewSet(rankFixture(0)), viewSet(viewMember(856, 0)), viewSet(viewMember(128, math.NaN()))} {
		if v, err := secvec.DecodePayloadViewRankModel(bad); err == nil || v != nil {
			t.Fatal("accepted invalid view ranker")
		}
	}
}

func TestPayloadViewCombination(t *testing.T) {
	const pack = secvec.Dim2xEvasionPackerObfusc
	policy := secvec.DetectionPolicy{Source: secvec.PayloadViewRisk, AlertAt: .5}
	for j := 0; j < 11; j++ {
		base := secvec.PayloadDetection{Alert: true, Source: secvec.PayloadFromModel}
		x := secvec.PVec2x{pack: .92, secvec.Dim2xMultiPrimConfirm: 1, secvec.Dim2xShortProbeRisk: .9}
		q := secvec.PayloadViewRanking{Available: true, Support: -1, Confirmation: -2}
		switch j {
		case 1:
			base.Source = secvec.PayloadFromBehavior
		case 2:
			base.Evidence.Localized = true
		case 3:
			base.Evidence.InCodeFence = true
		case 4:
			x[secvec.DimPrimSQLFunc] = x[pack]
		case 5:
			x[secvec.DimEvasionUnicodeSplit] = 1
		case 6:
			base.Prediction.IsOOD = true
		case 7:
			base.Prediction.AllowlistVetoed = true
		case 8:
			q.Support = 0
		case 9:
			q.Available = false
			q.Limited = 1
		case 10:
			q.Support = -math.SmallestNonzeroFloat64
		}
		r := secvec.DetectionResult{Alert: true, RiskScore: .8, Coverage: secvec.DetectionCoverage{Complete: true}}
		r, q = q.Apply(r, base, x)
		if !r.Alert || r.ShouldAlert(policy) != (j != 0 && j != 10) || r.ShouldReview(policy) {
			t.Fatal(j, r.RiskScore)
		}
	}
	q := secvec.PayloadViewRanking{Available: true, Confirmation: -math.SmallestNonzeroFloat64}
	r := secvec.DetectionResult{Coverage: secvec.DetectionCoverage{Complete: true}}
	r, q = q.Apply(r, secvec.PayloadDetection{}, secvec.PVec2x{})
	if r.ShouldAlert(policy) {
		t.Fatal("negative margin rounded up")
	}
}
