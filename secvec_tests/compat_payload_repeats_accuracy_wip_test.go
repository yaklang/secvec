//go:build secvec_accuracy_wip

package secvec_tests

import (
	"bytes"
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
	"testing"
)

func TestDocumentPredictionObservers(t *testing.T) {
	m, err := secvec.DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	raw := bytes.Repeat([]byte("Notes\n\n~~~go\nprint(3)\n~~~\n\n"), 16)
	q, ok := m.LexicalHead()
	if !ok {
		t.Fatal("missing lexical head")
	}
	counter := &countingProjection{q: q}
	custom := lexicalSnapshot(t, m, secvec.LexicalConfig{Projector: counter, Damping: m.LexicalState().Damping})
	got, err := custom.DetectPayload(raw)
	if err != nil || got.Segments < 4 || counter.calls != got.Segments {
		t.Fatalf("segments=%d, projections=%d: %v", got.Segments, counter.calls, err)
	}
	n, total := 0, 0
	observed, err := m.DetectPayloadWithStructure(raw, ragel.SyntaxOptions{Languages: ragel.SyntaxAll}, func(p secvec.PayloadStructure) {
		if p.Offset != total {
			t.Fatalf("visit starts at %d, expected %d", p.Offset, total)
		}
		n++
		total += p.Length
	})
	if err != nil || n != got.Segments || total != len(raw) || observed.Segments != n {
		t.Fatalf("%d visits, %d bytes: %v", n, total, err)
	}
}
