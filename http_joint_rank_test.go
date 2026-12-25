//go:build minirehs_regions

package secvec

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"math"
	"reflect"
	"slices"
	"testing"

	"github.com/yaklang/minirehs/ragel"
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
		var x jointVector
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

func TestHTTPJointProjection(t *testing.T) {
	v := HTTPRegion{Index: 5, Location: LocCookie}
	p := StructureProjection{FieldEncoding: ragel.FieldPercent, FieldErrorAt: -1}
	p.Vector[116] = 1
	p.Vector[0] = .25
	for i := 44; i < 48; i++ {
		p.Field[i] = 1
	}
	p.Sequence[92] = 1
	p.Sequence[16] = .375
	p.Field[20], p.Field[43], p.Field[48], p.Field[80] = 1, .625, .75, 1
	v.Vector[6], v.Vector[59] = 0, .5
	p.Markup[0], p.SQLRoles[32] = 1, 1
	p.Markup[4] = 1
	p.SQLRoles[31], p.SQLRoles[43] = 1, .25
	p.Markup[MarkupWidth], p.SQLRoles[SQLRoleWidth+32] = 1, 1
	p.Markup[MarkupWidth+35] = .75
	p.SQLRoles[SQLRoleWidth+43] = .5
	p.SQLRoles[int(StructureNormalized)*SQLRoleWidth+31] = .75
	p.SQLRoles[int(StructureBase64)*SQLRoleWidth+43] = 1
	var x jointVector
	x.observe(&v.Vector, &p)
	if x[88] != .375 || x[128] != 1 || x[158] != .625 || x[159] != .75 || x[191] != 1 || x[192] != 0 || x[223] != .75 || x[255] != 0 || x[263] != .5 || x[264] != 0 || x[327] != .75 || x[335] != 1 {
		t.Fatal("unexpected declared or pooled coordinates")
	}
	y := x
	y.alternative(&p)
	if !slices.Equal(x[:128], y[:128]) || y[128] != 0 || y[158] != .5 || y[159] != 0 || y[191] != .25 || y[192] != 1 || y[223] != 0 || y[255] != 1 || y[263] != .25 || y[264] != 1 || y[327] != 1 || y[335] != 1 {
		t.Fatal("incorrect alternative projection")
	}
	// Different replicas can support incompatible interpretations. Taking
	// a maximum first would manufacture a majority for the Cookie value.
	m, err := DecodeHTTPJointRankModel(jointSet(jointMember(128, 0, 0), jointMember(192, 0, 0), jointMember(0, 0, .25)))
	if err != nil {
		t.Fatal(err)
	}
	q := m.score(&v, 2, &p)
	if !q.Available || !q.Hypothesis || q.Margin != -1 || q.Alternative != -1 || q.Support != -1 || q.Rank != 2 || q.Index != 5 {
		t.Fatalf("invalid consensus %+v", q)
	}
	raw, err := DecodeHTTPJointRankModel(jointSet(jointMember(192, 0, 0)))
	if err != nil {
		t.Fatal(err)
	}
	if r := raw.score(&v, 1, &p); r.Support != 1 || r.Margin != -1 || r.Alternative != 1 {
		t.Fatal("wire support lost", r)
	}
	for i := 0; i < 5; i++ {
		z := p
		switch i {
		case 0:
			z.Sequence[92] = 0
		case 1:
			z.Markup[0] = 0
		case 2:
			z.SQLRoles[32] = 0
		case 3:
			z.MapLimited = true
		case 4:
			z.Field[44] = 0
		}
		if m.score(&v, 1, &z).Available {
			t.Fatal("accepted unobserved field", i)
		}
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

func TestHTTPJointObservation(t *testing.T) {
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	_, cfg, w := screenWorker(t)
	cfg.DisableSparseActive = true
	m, err := DecodeHTTPJointRankModel(jointSet(jointMember(0, -2, 0)))
	if err != nil {
		t.Fatal(err)
	}
	sample := []byte("GET /?q=example%20text HTTP/1.1\r\nHost: test.invalid\r\nCookie: k=%3Cb%3Eblue%3C%2Fb%3E; n=7\r\n\r\n")
	var baseline HTTPRegionWorkspace
	defer baseline.Close()
	if err = baseline.SetStructureOptions(JointRankStructure()); err != nil {
		t.Fatal(err)
	}
	bad := JointRankStructure()
	bad.CookiePercent = true
	for i, opt := range []HTTPStructureOptions{FieldRankStructure(), bad, JointRankStructure()} {
		if err = w.SetStructureOptions(opt); err != nil {
			t.Fatal(err)
		}
		for _, model := range []*HTTPJointRankModel{nil, {}, m} {
			if model == m && i == 2 {
				continue
			}
			r, q, e := d.DetectRankedResultInto(sample, cfg, nil, w, HTTPInputComplete, model)
			if e == nil || !r.Review || r.Coverage.Complete || q != (HTTPJointRanking{}) {
				t.Fatal("unavailable observation accepted")
			}
		}
	}
	for _, raw := range [][]byte{sample, []byte(shadowExample), nil, []byte("GET / HTTP/1.1\r\n\r\n"), sample} {
		for _, input := range []HTTPInputState{HTTPInputComplete, HTTPInputUnknown, HTTPInputPartial, 255} {
			want, ref := d.DetectResultInto(raw, cfg, nil, &baseline, input)
			r, q, e := d.DetectRankedResultInto(raw, cfg, nil, w, input, m)
			if (ref == nil) != (e == nil) {
				t.Fatal("changed error")
			}
			if e != nil {
				if !r.Review || q != (HTTPJointRanking{}) || !reflect.DeepEqual(want, r) {
					t.Fatal("stale rank")
				}
				continue
			}
			if q.RequestScore != want.RiskScore || r.RiskSource != HTTPJointRisk || q.Values+q.Identifiers != r.Coverage.Selected || q.Scalars+q.Scored+q.Unavailable != q.Values {
				t.Fatal("wrong metadata", q)
			}
			if bytes.Equal(raw, sample) && (q.Scored < 2 || q.Hypotheses != 1 || !q.Best.Available) {
				t.Fatal("absent Cookie", q)
			}
			if input != HTTPInputComplete && (q.Applied || !r.ShouldReview(DetectionPolicy{Source: HTTPJointRisk, AlertAt: .5})) {
				t.Fatal("unverified capture")
			}
			r.RiskScore, r.RiskSource = q.RequestScore, HTTPRequestRisk
			if !reflect.DeepEqual(want, r) {
				t.Fatal("changed native result")
			}
		}
	}
}
