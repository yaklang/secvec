//go:build minirehs_regions

package secvec

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"math"
	"testing"
)

func jointMember(feature uint16, bias, cut float64) []byte {
	le := binary.LittleEndian
	b := le.AppendUint16([]byte("SVJROL01"), 336)
	b = le.AppendUint16(b, 1)
	for _, f := range []float64{bias, cut, cut, cut} {
		b = le.AppendUint64(b, math.Float64bits(f))
	}
	b = le.AppendUint16(append(b, 3), feature)
	b = le.AppendUint64(append(b, 1, 2), math.Float64bits(.5))
	for _, f := range []float64{-1, 1} {
		b = le.AppendUint16(b, 65535)
		b = le.AppendUint64(append(b, 0, 0), math.Float64bits(f))
	}
	return fieldSeal(b)
}

func jointSet(members ...[]byte) []byte {
	b := roleSet(members...)
	copy(b, "SVJRNK01")
	return fieldSeal(b[:len(b)-sha256.Size])
}

func TestHTTPJointFormat(t *testing.T) {
	for _, feature := range []uint16{0, 254, 255, 256, 335} {
		b := jointSet(jointMember(feature, .75, .25))
		m, err := DecodeHTTPJointRankModel(b)
		if err != nil {
			t.Fatal(err)
		}
		clear(b)
		var x HTTPJointVector
		x[feature] = .5
		if m.support(&x) != -.5 {
			t.Fatal("tie or cut mismatch", feature)
		}
		x[feature] = math.Nextafter32(.5, 1)
		if m.support(&x) != 1.5 {
			t.Fatal("lost split", feature)
		}
		trees := make([][]httpParamNode, 8)
		for j := range trees {
			trees[j] = m.forests[0].trees[0]
		}
		if (compileHTTPTreeBlocks(trees) == nil) != (feature > 255) {
			t.Fatal("legacy block feature range", feature)
		}
	}
	a := jointMember(335, 0, 0)
	bad := func(at int, x byte) []byte {
		b := bytes.Clone(a[:len(a)-sha256.Size])
		b[at] = x
		return fieldSeal(b)
	}
	corrupt := bytes.Clone(a)
	corrupt[34] ^= 1
	narrow := roleMember(1, 248, 0)
	for i, b := range [][]byte{a, nil, jointSet(), roleSet(a), jointSet(a, a), jointSet(a, a, a, a, a, a, a),
		jointSet(corrupt), jointSet(narrow), jointSet(a, narrow, a), jointSet(bad(8, 0)), jointSet(bad(36, 1)),
		jointSet(bad(57, 0)), jointSet(bad(59, 2)), jointSet(jointMember(336, 0, 0)), jointSet(jointMember(65535, 0, 0)),
		jointSet(jointMember(1, math.Inf(1), 0)), jointSet(a)[:21], fieldSeal(append(bytes.Clone(jointSet(a)[:16+len(a)]), 1)),
	} {
		if v, err := DecodeHTTPJointRankModel(b); err == nil || v != nil {
			t.Fatal("accepted invalid input", i)
		}
	}
	if _, err := DecodePayloadRankModel(jointSet(a)); err == nil {
		t.Fatal("accepted as payload")
	}
}

func TestHTTPJointPolicy(t *testing.T) {
	policy := DetectionPolicy{Source: HTTPJointRisk, AlertAt: .5}
	native := DetectionResult{RiskScore: 1, RiskSource: HTTPRequestRisk, Alert: true, Attribution: string(HTTPAlertConfirmation), Coverage: DetectionCoverage{Complete: true}}
	for i := 0; i < 12; i++ {
		r := native
		q := HTTPJointRanking{Best: HTTPJointField{Available: true, Support: -1}}
		switch i {
		case 1:
			q.Best.Support = -math.SmallestNonzeroFloat64
		case 2:
			q.Best.Support = 0
		case 3:
			r.Attribution = string(HTTPAlertBehavior)
		case 4:
			q.Best.Available = false
		case 5:
			q.Unavailable = 1
		case 6:
			r.ProtocolAnomaly = true
		case 7:
			r.PolicyViolation = 1
		case 8:
			r.Review = true
		case 9:
			r.Coverage.Complete = false
		case 10:
			r.Alert = false
		}
		r.summarize()
		q.combine(&r, i != 11)
		if i == 2 && r.RiskScore != 1 {
			t.Fatal("a supported confirmation changed its order")
		}
		if q.Applied != (i <= 2) || (r.RiskScore >= .5) != (i >= 2 && i != 10) || q.RequestScore != 1 || r.RiskSource != HTTPJointRisk || r.AttackProbability != nil {
			t.Fatal(i, q, r)
		}
		review := i == 8 || i == 9
		if r.ShouldReview(policy) != review || r.ShouldAlert(policy) != (i >= 2 && i != 10 && !review) || r.ShouldBlock(policy) || r.ShouldAlert(DetectionPolicy{}) != (r.Alert && !review) {
			t.Fatal("policy", i)
		}
	}
}
