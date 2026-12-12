package secvec

import (
	"bytes"
	"reflect"
	"strings"
	"testing"
)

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

func TestDocumentWitnessOffsets(t *testing.T) {
	model, err := DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	prefix := bytes.Repeat([]byte("Part of a multilingual guide. 技术说明。\n\n"), 180)
	suffix := bytes.Repeat([]byte("\n\nMore description of ordinary use."), 170)
	for _, tt := range []struct {
		input, target, family string
		decoded               bool
	}{
		{"item=../../../../etc/passwd", "etc/passwd", ClassPathTraversal, false},
		{"delay=pg_sleep%28time%29--", "pg_sleep%28", ClassSQLi, true},
	} {
		raw := bytes.Join([][]byte{prefix, []byte(tt.input), suffix}, nil)
		before := bytes.Clone(raw)
		r, err := model.DetectPayload(raw)
		ev := r.Evidence
		if err != nil || !r.Alert || !ev.Localized || ev.Decoded != tt.decoded || r.Family != tt.family ||
			ev.ByteStart < len(prefix) || ev.ByteEnd > len(prefix)+len(tt.input) || !bytes.Contains(raw[ev.ByteStart:ev.ByteEnd], []byte(tt.target)) {
			t.Fatalf("wrong %s evidence %v %v %v %v", tt.family, r.Family, ev, r.Alert, err)
		}
		n := 0
		other, err := model.DetectPayloadWithContent(raw, ContentDetailed, func(_ int, c ContentProfile) { n += c.Bytes })
		if err != nil || n != len(raw) || !bytes.Equal(raw, before) || !reflect.DeepEqual(r, other) {
			t.Fatal("observations changed evidence")
		}
	}
}
