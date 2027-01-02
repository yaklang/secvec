//go:build minirehs_regions && secvec_accuracy_wip

package secvec_tests

import (
	"net/url"
	"testing"

	"github.com/yaklang/secvec"
)

func TestConstructedOperandSource(t *testing.T) {
	const left = "12 and chr(65) || chr(66) || chr(67) = "
	const right = "label(reverse(chr(65)),null)"
	_, cfg, w := screenWorker(t)
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	arg := url.QueryEscape(left + right)
	for _, opt := range []secvec.HTTPStructureOptions{{}, {Mode: secvec.HTTPStructureAll}, {Mode: secvec.HTTPStructureAdaptive, MaxBytes: 16}, {}} {
		if err := w.SetStructureOptions(opt); err != nil {
			t.Fatal(err)
		}
		for i, q := range []string{arg, url.QueryEscape(left) + "&value=" + url.QueryEscape(right), url.QueryEscape(arg), arg + "%"} {
			raw := []byte("GET /report?label=" + q + " HTTP/1.1\r\nHost: example.test\r\n\r\n")
			r, advice, err := d.ShadowInto(raw, cfg, nil, w, secvec.HTTPShadowOptions{Input: secvec.HTTPInputComplete})
			if err != nil || (r.Evidence.Kind == secvec.HTTPBehaviorSQL) != (i == 0) ||
				i == 0 && (!r.Alert || r.Incomplete || r.Evidence.Location != secvec.LocQuery || advice.Basis != secvec.HTTPBasisUnknown) {
				t.Fatalf("mode=%d case=%d evidence=%+v basis=%d err=%v", opt.Mode, i, r.Evidence, advice.Basis, err)
			}
		}
	}
}
