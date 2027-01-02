//go:build secvec_accuracy_wip

package secvec_tests

import (
	"testing"

	"github.com/yaklang/secvec"
)

var layoutExamples = []struct{ label, text, permuted string }{
	{secvec.ClassReconScanner, "ExportFile21-208004_fr-ca.2", "ExportFile21-2fr08004_-ca.2"},
	{secvec.ClassCMDi, "report_(1).pdf", "report_(p).1df"},
	{secvec.ClassCMDi, "report(2).pdf", "report(2.)pdf"},
	{secvec.ClassCMDi, "region:West|count:987564|ratio:10.35", "region:West|count:987564|ratio:.1035"},
	{secvec.ClassSuspiciousObfusc, "filters[2]=Sports9&series[]=Summer", "filters2[]=Sports9&series[]=Summer"},
	{secvec.ClassCMDi, "total(rate(server_bytes[1h]))", "total(rate(server_bytes[h1]))"},
	{secvec.ClassCMDi, `extract(sensors_last{rack="west"}[30s])`, `extract(sensors_last{rack="west"}[3s0])`},
	{secvec.ClassCMDi, `$[?@.a=='red']`, `$[?@.a='red'=]`},
	{secvec.ClassCMDi, `$[?@.box==12]`, `$[?@.box=1=2]`},
	{secvec.ClassCMDi, `module(4.25)>=6u`, `module(4.25)>=u6`},
	{secvec.ClassCMDi, `box(31U)==-12.0`, `box(3U1)==-12.0`},
}

func TestStructuredLiteralDetection(t *testing.T) {
	for _, load := range []func() (*secvec.Model, error){secvec.DefaultPayloadModel, secvec.DefaultPayloadModel64} {
		m, err := load()
		if err != nil {
			t.Fatal(err)
		}
		for _, tc := range layoutExamples {
			b := []byte(tc.text)
			a, err := m.DetectPayload(b)
			if err != nil || a.Alert || a.Review || a.Source != secvec.PayloadFromContext || a.Incomplete || a.ScannedBytes != len(b) || a.Risk != 0 || a.Family != "" || a.Prediction.Label != tc.label || !a.Prediction.IsAttack {
				t.Fatalf("%q: unexpected decision %+v, err %v", tc.text, a, err)
			}
			for _, mode := range []secvec.ContentMode{secvec.ContentCompact, secvec.ContentDetailed} {
				d, err := m.DetectPayloadWithViews(b, mode, func(int, secvec.ContentViews) {})
				if err != nil || d.Source != a.Source || d.Review || d.Alert || d.Incomplete || d.Prediction.AttackProb != a.Prediction.AttackProb || d.Prediction.Label != a.Prediction.Label {
					t.Fatalf("observations changed the decision for %q", tc.text)
				}
			}
		}
	}
}
