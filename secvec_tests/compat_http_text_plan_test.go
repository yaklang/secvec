//go:build minirehs_regions && secvec_accuracy_wip

package secvec_tests

import (
	"testing"

	"github.com/yaklang/secvec"
)

func TestDetectorUsesParameterPlan(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range []struct {
		params               string
		fields, raw, derived int
	}{
		{"axios(x)=a&field=fetch%28data%29", 4, 1, 1},
		{"theme=day&fetch=(b)", 4, 0, 0},
		{"a=select&b=axios", 4, 0, 0},
	} {
		res, err := d.DetectInto([]byte("GET /demo?"+item.params+" HTTP/1.1\r\nHost: example.test\r\n\r\n"), cfg, nil, w)
		if err != nil {
			t.Fatal(err)
		}
		v := res.Regions.Stats.ParameterText
		if v.Fields != item.fields || v.NetworkCalls != item.raw || v.DerivedNetworkCalls != item.derived || v.MatcherSteps != v.RawBytes+v.DerivedBytes-v.SharedBytes || v.RawBytes != len(item.params)-3 {
			t.Errorf("%s %+v", item.params, v)
		}
		if item.params == "a=select&b=axios" && res.Alert {
			t.Error("keyword alone changed the verdict")
		}
	}
}

func TestDetectorExpressionFieldBoundary(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	// The first equality is encoded in the key. Assignment inside the
	// value refers only to that value and cannot cross into the next pair.
	params := "1%2B2%2A3%3D7=price=10+20*3&left=2%2B&right=9"
	res, err := d.DetectInto([]byte("GET /?"+params+" HTTP/1.1\r\nHost: example.test\r\n\r\n"), cfg, nil, w)
	if err != nil {
		t.Fatal(err)
	}
	s := res.Regions.Stats.ParameterText
	if s.Fields != 6 || s.TrueComparisons != 1 || s.Assignments != 1 || s.Numbers != 9 || s.Expressions != 6 {
		t.Fatalf("%+v", s)
	}
}
