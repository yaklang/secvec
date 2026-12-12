package secvec

import (
	"bytes"
	"crypto/sha256"
	"reflect"
	"strings"
	"testing"
)

func TestOpaquePayloadEvidence(t *testing.T) {
	digest := sha256.Sum256([]byte("opaque format sample 1"))
	for _, model := range []func() (*Model, error){DefaultPayloadModel, DefaultPayloadModel64} {
		m, err := model()
		if err != nil {
			t.Fatal(err)
		}
		raw := bytes.Clone(digest[:])
		r, err := m.DetectPayload(raw)
		if err != nil || r.Incomplete || r.Alert || r.Review || r.Source != PayloadFromBinary ||
			r.Family != "" || r.Risk != 0 || r.ScannedBytes != len(raw) || r.Evidence.Localized ||
			!r.Prediction.IsAttack || r.Prediction.Label != ClassSuspiciousObfusc {
			t.Fatalf("opaque decision or legacy prediction changed: %+v %v", r, err)
		}
		for _, mode := range []ContentMode{ContentCompact, ContentDetailed} {
			seen := 0
			other, err := m.DetectPayloadWithContent(raw, mode, func(_ int, p ContentProfile) {
				seen += p.Bytes
				if p.Shape&ShapeOpaque == 0 {
					t.Error("missing binary content evidence")
				}
			})
			if err != nil || !reflect.DeepEqual(r, other) || seen != len(raw) || !bytes.Equal(raw, digest[:]) {
				t.Fatal("observations changed the opaque decision")
			}
		}
	}
}

func TestShortBinaryPayload(t *testing.T) {
	for _, load := range []func() (*Model, error){DefaultPayloadModel, DefaultPayloadModel64} {
		m, err := load()
		if err != nil {
			t.Fatal(err)
		}
		for _, raw := range [][]byte{{2, 1, 42}, {2, 2, 1, 0}, {1, 1, 255}, {5, 0}} {
			for _, mode := range []ContentMode{ContentCompact, ContentDetailed} {
				r, err := m.DetectPayloadWithContent(raw, mode, func(int, ContentProfile) {})
				if err != nil || r.Alert || r.Review || r.Incomplete || r.Source != PayloadFromBinary ||
					r.ScannedBytes != len(raw) || !r.Prediction.IsAttack || r.Prediction.Label != ClassSuspiciousObfusc {
					t.Fatalf("%x mode %d: %+v %v", raw, mode, r, err)
				}
			}
		}
		for _, raw := range []string{"\x00", "a\x00b\x00", "\r\n\x00\x00", "\x01\x02%20", "\x01\x02中", "\x01\x02\\n", "\x01\x02abcd"} {
			r, err := m.DetectPayload([]byte(raw))
			if err != nil || r.Source == PayloadFromBinary {
				t.Fatalf("discounted %q: %+v %v", raw, r, err)
			}
		}
	}
}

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
