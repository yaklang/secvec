//go:build minirehs_regions

package secvec_tests

import (
	"reflect"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
)

func valueObserverFixture(t testing.TB, feature uint16) (*secvec.HTTPDetector, secvec.HTTPMultiConfig, *secvec.HTTPSemanticRankModel, *secvec.PayloadSemanticRankModel) {
	t.Helper()
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := secvec.DefaultHTTPScreenConfig()
	if err != nil {
		t.Fatal(err)
	}
	teacher := semanticTeacher(t)
	m, err := secvec.DecodeHTTPSemanticRankModel(semanticHTTPBundle(teacher, semanticHTTPMember(feature, 0, 0)), teacher)
	if err != nil {
		t.Fatal(err)
	}
	return d, cfg, m, teacher
}

const observedRequest = "POST /?selection=blue%20sky+today&k=same%20thing&k=same%20thing&bad=%xz HTTP/1.1\r\n" +
	"Cookie: selection=red+green; k=%xz; pref=blue%20sky; q=bird%25; n=7\r\n" +
	"Content-Type: application/x-www-form-urlencoded\r\n\r\n" +
	"selection=snow+and%20ice&note=%2520sun+moon"

func TestHTTPSemanticValueParity(t *testing.T) {
	d, cfg, _, teacher := valueObserverFixture(t, 358)
	var plain, watch secvec.HTTPSemanticWorkspace
	defer plain.Close()
	defer watch.Close()
	controls := []string{observedRequest,
		"GET /?red%20name=x&items%5B0%5D=blue%20sky&%3Cspan%3E=lit HTTP/1.1\r\nCookie: a%2Bb=green+yellow; d=80%\r\n\r\n",
		"POST / HTTP/1.1\r\nContent-Type: application/json\r\n\r\n" + `{"a\u0020b":"red","nest":{"k":"hello world"},"colors":[true,false,null]}`,
		"GET /?word=YWJjZA%3D%3D&b=red+blue%20sky&k=other+word HTTP/1.1\r\n\r\n",
		"POST / HTTP/1.1\r\nContent-Type: application/json\r\n\r\n" + `{"a":"hello &amp; world","b":"YWJjZA==","c":"a+b%20c","d":"a\\b"}`,
		"POST / HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nname=some+words&abc=YWJjZA==&item=%2520",
		"GET /?" + strings.Repeat("note=sky%20blue&", 22) + "q=rain%2520snow HTTP/1.1\r\n\r\n",
		"POST / HTTP/1.1\r\nContent-Type: application/json\r\n\r\n{\"city\":\"New\\u0020York\",\"n\":7}",
		"GET /?n=3 HTTP/1.1\r\n\r\n", "", observedRequest}
	for _, j := range []uint16{358, 87, 102, 137, 161, 103} {
		model, err := secvec.DecodeHTTPSemanticRankModel(semanticHTTPBundle(teacher, semanticHTTPMember(j, 0, 0)), teacher)
		if err != nil {
			t.Fatal(err)
		}
		for _, selection := range []ragel.RegionSelection{{MaxK: 1}, {MinK: 2, MaxK: 7, ExpandAt: .45}, {}} {
			cfg.Selection = selection
			for _, limit := range []int{0, 4, 1} {
				var scored, extra int
				err := watch.SetValueObserver(secvec.HTTPSemanticValueOptions{Reserve: limit, Visit: func(v secvec.HTTPSemanticValue) error {
					if v.ErrorAt >= 0 {
						t.Fatal("unexpected failed hypothesis")
					}
					if v.Rank > 0 && v.Offset == 0 {
						scored++
					}
					if v.ReserveRank > 0 {
						extra++
					}
					return nil
				}})
				if err != nil {
					t.Fatal(err)
				}
				for i, raw := range controls {
					input := secvec.HTTPInputComplete
					if i == 0 {
						input = secvec.HTTPInputPartial
					}
					scored, extra = 0, 0
					want, orig, refErr := d.DetectSemanticResultInto([]byte(raw), cfg, nil, &plain, input, model)
					got, q, err := d.DetectSemanticResultInto([]byte(raw), cfg, nil, &watch, input, model)
					seen, baseline := watch.Selection(), plain.Selection()
					if (err != nil) != (refErr != nil) || !reflect.DeepEqual(got, want) || orig != q ||
						scored != q.Scored || extra > limit || err == nil && (!reflect.DeepEqual(seen.Fields, baseline.Fields) ||
						!reflect.DeepEqual(seen.Spans, baseline.Spans)) {
						t.Fatalf("changed output or stale reading feature=%d selection=%+v limit=%d case=%d", j, selection, limit, i)
					}
				}
			}
		}
	}
}
