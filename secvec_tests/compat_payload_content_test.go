//go:build secvec_accuracy_wip

package secvec_tests

import (
	"bytes"
	"crypto/sha256"
	"reflect"
	"testing"

	"github.com/yaklang/secvec"
)

func TestOpaquePayloadEvidence(t *testing.T) {
	digest := sha256.Sum256([]byte("opaque format sample 1"))
	for _, model := range []func() (*secvec.Model, error){secvec.DefaultPayloadModel, secvec.DefaultPayloadModel64} {
		m, err := model()
		if err != nil {
			t.Fatal(err)
		}
		raw := bytes.Clone(digest[:])
		r, err := m.DetectPayload(raw)
		if err != nil || r.Incomplete || r.Alert || r.Review || r.Source != secvec.PayloadFromBinary ||
			r.Family != "" || r.Risk != 0 || r.ScannedBytes != len(raw) || r.Evidence.Localized ||
			!r.Prediction.IsAttack || r.Prediction.Label != secvec.ClassSuspiciousObfusc {
			t.Fatalf("opaque decision or legacy prediction changed: %+v %v", r, err)
		}
		for _, mode := range []secvec.ContentMode{secvec.ContentCompact, secvec.ContentDetailed} {
			seen := 0
			other, err := m.DetectPayloadWithContent(raw, mode, func(_ int, p secvec.ContentProfile) {
				seen += p.Bytes
				if p.Shape&secvec.ShapeOpaque == 0 {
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
	for _, load := range []func() (*secvec.Model, error){secvec.DefaultPayloadModel, secvec.DefaultPayloadModel64} {
		m, err := load()
		if err != nil {
			t.Fatal(err)
		}
		for _, raw := range [][]byte{{2, 1, 42}, {2, 2, 1, 0}, {1, 1, 255}, {5, 0}} {
			for _, mode := range []secvec.ContentMode{secvec.ContentCompact, secvec.ContentDetailed} {
				r, err := m.DetectPayloadWithContent(raw, mode, func(int, secvec.ContentProfile) {})
				if err != nil || r.Alert || r.Review || r.Incomplete || r.Source != secvec.PayloadFromBinary ||
					r.ScannedBytes != len(raw) || !r.Prediction.IsAttack || r.Prediction.Label != secvec.ClassSuspiciousObfusc {
					t.Fatalf("%x mode %d: %+v %v", raw, mode, r, err)
				}
			}
		}
		for _, raw := range []string{"\x00", "a\x00b\x00", "\r\n\x00\x00", "\x01\x02%20", "\x01\x02中", "\x01\x02\\n", "\x01\x02abcd"} {
			r, err := m.DetectPayload([]byte(raw))
			if err != nil || r.Source == secvec.PayloadFromBinary {
				t.Fatalf("discounted %q: %+v %v", raw, r, err)
			}
		}
	}
}

func TestDocumentWitnessOffsets(t *testing.T) {
	model, err := secvec.DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	prefix := bytes.Repeat([]byte("Part of a multilingual guide. 技术说明。\n\n"), 180)
	suffix := bytes.Repeat([]byte("\n\nMore description of ordinary use."), 170)
	for _, tt := range []struct {
		input, target, family string
		decoded               bool
	}{
		{"item=../../../../etc/passwd", "etc/passwd", secvec.ClassPathTraversal, false},
		{"delay=pg_sleep%28time%29--", "pg_sleep%28", secvec.ClassSQLi, true},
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
		other, err := model.DetectPayloadWithContent(raw, secvec.ContentDetailed, func(_ int, c secvec.ContentProfile) { n += c.Bytes })
		if err != nil || n != len(raw) || !bytes.Equal(raw, before) || !reflect.DeepEqual(r, other) {
			t.Fatal("observations changed evidence")
		}
	}
}
