//go:build minirehs_regions && secvec_accuracy_wip

package secvec_tests

import (
	"net/url"
	"testing"

	"github.com/yaklang/secvec"
)

func TestConstructedOperandLocation(t *testing.T) {
	const value = "12 and chr(65) || chr(66) || chr(67) = label(reverse(chr(65)),null)"
	_, cfg, w := screenWorker(t)
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	path := url.PathEscape(value)
	for _, tc := range []struct {
		leaf, header string
		loc          secvec.ParamLocation
		match        bool
	}{
		{path, "report", secvec.LocPath, true},
		{"report", value, secvec.LocHeader, true},
		{url.QueryEscape(value), "report", secvec.LocPath, false},
		{url.PathEscape(path), "report", secvec.LocPath, false},
		{"report", path, secvec.LocHeader, false},
		{path + "%", "report", secvec.LocPath, false},
		{path[:len(path)/2], path[len(path)/2:], secvec.LocPath, false},
		{"report", value + "x", secvec.LocHeader, false},
		{"report", "12 and label(height) = 7 and width > 11", secvec.LocHeader, false},
	} {
		raw := []byte("GET /items/" + tc.leaf + " HTTP/1.1\r\nHost: example.test\r\nX-Label: " + tc.header + "\r\n\r\n")
		r, advice, err := d.ShadowInto(raw, cfg, nil, w, secvec.HTTPShadowOptions{Input: secvec.HTTPInputComplete})
		if err != nil || (r.Evidence.Kind == secvec.HTTPBehaviorSQL) != tc.match || tc.match && (r.Incomplete || !r.Alert || r.Evidence.Location != tc.loc || advice.Basis != secvec.HTTPBasisUnknown) {
			t.Errorf("loc=%v want=%v evidence=%+v alert=%v incomplete=%v basis=%d err=%v", tc.loc, tc.match, r.Evidence, r.Alert, r.Incomplete, advice.Basis, err)
		}
	}
}
