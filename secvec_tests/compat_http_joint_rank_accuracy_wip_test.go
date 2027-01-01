//go:build minirehs_regions && secvec_accuracy_wip

package secvec_tests

import (
	"bytes"
	"github.com/yaklang/secvec"
	"reflect"
	"testing"
)

func TestHTTPJointObservation(t *testing.T) {
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	_, cfg, w := screenWorker(t)
	cfg.DisableSparseActive = true
	m, err := secvec.DecodeHTTPJointRankModel(jointSet(jointMember(0, -2, 0)))
	if err != nil {
		t.Fatal(err)
	}
	sample := []byte("GET /?q=example%20text HTTP/1.1\r\nHost: test.invalid\r\nCookie: k=%3Cb%3Eblue%3C%2Fb%3E; n=7\r\n\r\n")
	var baseline secvec.HTTPRegionWorkspace
	defer baseline.Close()
	if err = baseline.SetStructureOptions(secvec.JointRankStructure()); err != nil {
		t.Fatal(err)
	}
	bad := secvec.JointRankStructure()
	bad.CookiePercent = true
	for i, opt := range []secvec.HTTPStructureOptions{secvec.FieldRankStructure(), bad, secvec.JointRankStructure()} {
		if err = w.SetStructureOptions(opt); err != nil {
			t.Fatal(err)
		}
		for _, model := range []*secvec.HTTPJointRankModel{nil, {}, m} {
			if model == m && i == 2 {
				continue
			}
			r, q, e := d.DetectRankedResultInto(sample, cfg, nil, w, secvec.HTTPInputComplete, model)
			if e == nil || !r.Review || r.Coverage.Complete || q != (secvec.HTTPJointRanking{}) {
				t.Fatal("unavailable observation accepted")
			}
		}
	}
	for _, raw := range [][]byte{sample, []byte(shadowExample), nil, []byte("GET / HTTP/1.1\r\n\r\n"), sample} {
		for _, input := range []secvec.HTTPInputState{secvec.HTTPInputComplete, secvec.HTTPInputUnknown, secvec.HTTPInputPartial, 255} {
			want, ref := d.DetectResultInto(raw, cfg, nil, &baseline, input)
			r, q, e := d.DetectRankedResultInto(raw, cfg, nil, w, input, m)
			if (ref == nil) != (e == nil) {
				t.Fatal("changed error")
			}
			if e != nil {
				if !r.Review || q != (secvec.HTTPJointRanking{}) || !reflect.DeepEqual(want, r) {
					t.Fatal("stale rank")
				}
				continue
			}
			if q.RequestScore != want.RiskScore || r.RiskSource != secvec.HTTPJointRisk || q.Values+q.Identifiers != r.Coverage.Selected || q.Scalars+q.Scored+q.Unavailable != q.Values {
				t.Fatal("wrong metadata", q)
			}
			if bytes.Equal(raw, sample) && (q.Scored < 2 || q.Hypotheses != 1 || !q.Best.Available) {
				t.Fatal("absent Cookie", q)
			}
			if input != secvec.HTTPInputComplete && (q.Applied || !r.ShouldReview(secvec.DetectionPolicy{Source: secvec.HTTPJointRisk, AlertAt: .5})) {
				t.Fatal("unverified capture")
			}
			r.RiskScore, r.RiskSource = q.RequestScore, secvec.HTTPRequestRisk
			if !reflect.DeepEqual(want, r) {
				t.Fatal("changed native result")
			}
		}
	}
}
