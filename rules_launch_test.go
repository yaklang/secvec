package secvec

import (
	"strings"
	"testing"
)

func TestLaunchPayloadWitness(t *testing.T) {
	for n, v := range []string{"sh -c pwd", "sh%20-c%20pwd"} {
		contractBehavior(t, []byte(v), func(s *contractInterval) {
			d := s.candidate(PayloadDetection{})
			if d.Family != ClassCMDi || !d.Alert || d.Review || d.Source != PayloadFromBehavior ||
				d.Evidence.ByteStart != 0 || d.Evidence.ByteEnd != len(v) || d.Evidence.Decoded != (n == 1) ||
				!d.Evidence.Localized || d.Evidence.DominantChain != "shell_command" {
				t.Errorf("bad evidence for %q, %+v", v, d.Evidence)
			}
			veto := PayloadDetection{Prediction: Prediction{AllowlistVetoed: true}}
			prior := PayloadDetection{Alert: true, Family: ClassXSS}
			if s.candidate(veto).Alert || s.candidate(prior).Alert || s.z.best.Family != prior.Family || !s.z.best.Alert {
				t.Error("overrode a prior decision")
			}
			s.z.seed.sum.inCodeFence = true
			if s.candidate(PayloadDetection{}).Alert {
				t.Error("promoted fenced example")
			}
		})
	}
}

func TestPlainDocumentBoundaries(t *testing.T) {
	csv := contractCSV(t)
	for _, lf := range []string{"\n", "\r\n"} {
		table := "sku,amount" + lf + "A,3.60" + lf + "B,1.00"
		contractBehavior(t, []byte(table), func(s *contractInterval) {
			if !s.explained(ClassCRLF) || s.explained(ClassSQLi) {
				t.Error("CSV resolution leaked across families")
			}
		})
		for _, extra := range []string{"field: data", "value", "a,=b", "a,b,c", "a,\x00"} {
			if csv([]byte(table + lf + extra)) {
				t.Error(extra)
			}
		}
	}
	page := "<!DOCTYPE html><html><head><title>Library</title></head><body><h2>Open hours</h2></body></html>"
	form := "<form method='get' action='/catalog/find'><input type='search' name='query'><button>Find</button></form>"
	for _, tc := range []struct{ text, family string }{{page, ClassXXE}, {form, ClassXSS}} {
		contractBehavior(t, []byte(tc.text), func(s *contractInterval) {
			if !s.explained(tc.family) {
				t.Errorf("missing document proof for %q", tc.family)
			}
		})
	}
	for _, v := range []string{strings.Replace(page, "<head>", "<head><!--extra-->", 1), page + "text",
		strings.Replace(form, "/catalog", "//example.invalid", 1), strings.Replace(form, "search", "password", 1),
		strings.Replace(form, "search", "hidden", 1), strings.Replace(form, "query", "csrf_token", 1),
		strings.Replace(form, "<input", "<input onclick=''", 1), strings.Replace(form, "method", "action='/extra' method", 1),
		strings.Replace(form, "/catalog", "/../catalog", 1), form + form} {
		if readContractDocument(t, []byte(v)).HTMLKind != "" {
			t.Error("unexpected resolution", v)
		}
	}
}
