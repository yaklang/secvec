package secvec

import (
	"bytes"
	"crypto/sha256"
	"strings"
	"testing"
)

func TestOpaquePayloadGuard(t *testing.T) {
	digest := sha256.Sum256([]byte("opaque format sample 1"))
	eligible := func(raw []byte, mutate func(*contractInterval)) bool {
		t.Helper()
		var eligible bool
		contractBehavior(t, raw, func(s *contractInterval) {
			if mutate != nil {
				mutate(s)
			}
			p := Prediction{Label: ClassSuspiciousObfusc, IsAttack: true}
			r := PayloadDetection{Alert: true, Family: p.Label, Prediction: p}
			r = s.resolveAlert(r)
			eligible = !r.Alert || r.Review
		})
		return eligible
	}
	if !eligible(digest[:], nil) {
		t.Fatal("control is ineligible")
	}
	for _, mutate := range []func(*contractInterval){
		func(s *contractInterval) { s.z.seed.sum.zeroChainHits = false },
		func(s *contractInterval) { s.z.seed.sum.hardExploit = true },
		func(s *contractInterval) {
			s.pre.active |= 1 << (DimPrimTemplateExpr - 24)
			s.vector[DimPrimTemplateExpr] = 1
		},
		func(s *contractInterval) { s.z.stats.B64Len = 20 },
		func(s *contractInterval) { s.z.stats.NestedLayers = 2 },
		func(s *contractInterval) { s.z.stats.BidiMarkHits = 1 },
		func(s *contractInterval) { s.z.stats.HexUniEsc += 5 },
		func(s *contractInterval) { s.z.stats.BytesTotal-- },
	} {
		if eligible(digest[:], mutate) {
			t.Fatal("independent signal was discounted")
		}
	}
	for _, raw := range [][]byte{
		digest[:12], bytes.Repeat([]byte{0xff, 0}, 24),
		append(digest[:], "ordinary message"...), append(digest[:], "%20"...),
		append(digest[:], "/etc/passwd"...), append(digest[:], "/etc%2fpasswd"...),
	} {
		if eligible(raw, nil) {
			t.Fatalf("discounted mixed or uninformative region (%d bytes)", len(raw))
		}
	}
}

func TestIndependentContentCues(t *testing.T) {
	const prose = "The client documentation links to the schema at `/openapi.json` for readers who want to learn about the available fields."
	const assertion = "\tAssert(index < state->capacity);\n\tAssert(state->values != NULL);"
	run := func(raw, class string, guard bool) bool {
		t.Helper()
		var resolved bool
		contractBehavior(t, []byte(raw), func(s *contractInterval) {
			if guard {
				s.pre.active |= 1 << (DimPrimXSSTagDOM - 24)
				s.vector[DimPrimXSSTagDOM] = 1
			}
			r := PayloadDetection{Alert: true, Family: class, Prediction: Prediction{Label: class, IsAttack: true}}
			r = s.resolveAlert(r)
			resolved = !r.Alert && !r.Review && r.Source == PayloadFromContext
		})
		return resolved
	}
	for _, example := range []struct{ raw, class string }{
		{prose, ClassReconScanner}, {assertion, ClassCodeWebShell},
	} {
		if !run(example.raw, example.class, false) {
			t.Errorf("reference not resolved: %q", example.raw)
		}
		for _, bad := range []string{example.raw + "\x00", example.raw + " %20", example.raw + "\v"} {
			if run(bad, example.class, false) {
				t.Fatal("ambiguous content was resolved")
			}
		}
		if run(example.raw, example.class, true) {
			t.Fatal("unrelated family suppressed")
		}
	}
	for _, raw := range []string{"/openapi.json", "GET /openapi.json HTTP/1.1", prose + " /swagger-ui", strings.ReplaceAll(prose, "`", "/")} {
		if run(raw, ClassReconScanner, false) {
			t.Fatal("unaccounted probe")
		}
	}
	for _, raw := range []string{assertion + "\n\teval(item);", assertion + "\n\tAssert($value);", assertion + "\n\tAssert(\"text\");", assertion + " ("} {
		if run(raw, ClassCodeWebShell, false) {
			t.Fatal("unaccounted execution")
		}
	}
}
