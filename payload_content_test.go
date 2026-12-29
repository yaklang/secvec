package secvec

import (
	"bytes"
	"crypto/sha256"
	"strings"
	"testing"
)

func TestOpaquePayloadGuard(t *testing.T) {
	digest := sha256.Sum256([]byte("opaque format sample 1"))
	eligible := func(raw []byte, mutate func(*payloadStream)) bool {
		t.Helper()
		s := newPayloadStream(raw)
		defer s.close()
		if !s.next() || len(s.spans) > 0 {
			t.Fatal("expected one region")
		}
		if mutate != nil {
			mutate(&s)
		}
		p := Prediction{Label: ClassSuspiciousObfusc, IsAttack: true}
		r := PayloadDetection{Alert: true, Family: p.Label, Prediction: p}
		if err := r.checkContent(&s); err != nil {
			t.Fatal(err)
		}
		return !r.Alert || r.Review
	}
	if !eligible(digest[:], nil) {
		t.Fatal("control is ineligible")
	}
	for _, mutate := range []func(*payloadStream){
		func(s *payloadStream) { s.sum.zeroChainHits = false },
		func(s *payloadStream) { s.sum.hardExploit = true },
		func(s *payloadStream) { s.pre.active |= 1 << (DimPrimTemplateExpr - 24) },
		func(s *payloadStream) { s.ws.sc.Stats.B64Len = 20 },
		func(s *payloadStream) { s.ws.sc.Stats.NestedLayers = 2 },
		func(s *payloadStream) { s.ws.sc.Stats.BidiMarkHits = 1 },
		func(s *payloadStream) { s.ws.sc.Stats.HexUniEsc += 5 },
		func(s *payloadStream) { s.ws.sc.Stats.BytesTotal-- },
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
		s := newPayloadStream([]byte(raw))
		defer s.close()
		if !s.next() || len(s.spans) != 0 {
			t.Fatal("expected one complete segment")
		}
		if guard {
			s.pre.active |= 1 << (DimPrimXSSTagDOM - 24)
		}
		r := PayloadDetection{Alert: true, Family: class, Prediction: Prediction{Label: class, IsAttack: true}}
		if err := r.checkContent(&s); err != nil {
			t.Fatal(err)
		}
		return !r.Alert && !r.Review && r.Source == PayloadFromContext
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
