//go:build minirehs_regions

package secvec_tests

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/yaklang/secvec"
)

func reviewAsset(t testing.TB, kind string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "assets", "http_"+kind+".svhf"))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestReviewProjectionIsolation(t *testing.T) {
	m, err := secvec.DecodeHTTPJointRankModel(jointSet(jointMember(0, .75, .25)))
	if err != nil {
		t.Fatal(err)
	}
	for _, i := range []int{-1, 1} {
		if _, _, ok := m.Replica(i); ok {
			t.Fatal("invalid replica index")
		}
	}
	member, weak, ok := m.Replica(0)
	if !ok || weak != .25 {
		t.Fatal("invalid baseline")
	}
	member.Trees[0][1].Value = 99
	if v, ok := m.Support(&secvec.HTTPJointVector{}); !ok || v != -.5 {
		t.Fatal("replica aliases model")
	}
	if _, _, ok := (secvec.HTTPJointRanking{}).Project(secvec.DetectionResult{RiskSource: secvec.HTTPJointRisk}, true); ok {
		t.Fatal("double projection accepted")
	}
	f, cfg, w := screenWorker(t)
	report, c, err := f.ReviewCandidatesInto(verifiedReviewRequest(), cfg, nil, w)
	if err != nil || len(c) == 0 {
		t.Fatal("missing candidates", err)
	}
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	p := d.Thresholds().Review
	if _, ok := p.ReplayReview(report, c, &secvec.HTTPRegionWorkspace{}); ok {
		t.Fatal("foreign workspace accepted")
	}
	bad := c[0]
	bad.Field = -1
	if _, ok := p.ReplayReview(report, []secvec.HTTPReviewCandidate{bad}, w); ok {
		t.Fatal("invalid field accepted")
	}
}

func TestDispatchIdentityReadout(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	head := "GET /catalog?field="
	value := "part(category(books),quantity(17),area=store)"
	raw := []byte(head + value + " HTTP/1.1\r\nHost: example.test\r\n\r\n")
	slot := raw[len(head) : len(head)+len(value)]
	other := append([]byte(nil), slot...)
	seen := 0
	w.ObserveDispatch(func(x secvec.HTTPDispatch) {
		if x.Origin.Owns(other) {
			t.Fatal("same content treated as same field")
		}
		if x.Origin.Owns(slot) {
			seen++
		}
	})
	first, err := d.DetectInto(raw, cfg, nil, w)
	if err != nil || seen != 1 {
		t.Fatalf("identity sample deliveries %d: %v", seen, err)
	}
	w.ObserveDispatch(nil)
	next, err := d.DetectInto(raw, cfg, nil, w)
	if err != nil || seen != 1 || first.Alert != next.Alert || first.Outcome != next.Outcome || first.Review != next.Review {
		t.Fatal("delivery observer changed outcome or outlived detach", err)
	}
}
