//go:build minirehs_regions && secvec_accuracy_wip

package secvec_tests

import (
	"reflect"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
)

func TestHTTPSemanticSelectionOwnership(t *testing.T) {
	d, cfg, seq, teacher := valueObserverFixture(t, 103)
	digest := teacher.ModelDigest()
	digest[0] ^= 1
	if digest == teacher.ModelDigest() {
		t.Fatal("returned digest aliases the model")
	}
	wire, err := secvec.DecodeHTTPSemanticRankModel(semanticHTTPBundle(teacher, semanticHTTPMember(87, 0, 0)), teacher)
	if err != nil {
		t.Fatal(err)
	}
	var w secvec.HTTPSemanticWorkspace
	defer w.Close()
	if _, ok := w.FieldObservation(1); ok {
		t.Fatal("new workspace has a rank")
	}
	// Deliberately include a request with incomplete field observations.
	// Selection alone must not confer rank support or transition evidence.
	_, initial, err := d.DetectSemanticResultInto([]byte(observedRequest), cfg, nil, &w, secvec.HTTPInputComplete, seq)
	if err != nil || initial.Unavailable == 0 {
		t.Fatalf("missing unavailable control: %v %+v", err, initial)
	}
	unavailable := 0
	for i, field := range w.Selection().Fields {
		o, ok := w.FieldObservation(i + 1)
		if !ok || o.Index != field.Index {
			t.Fatal("selection order changed")
		}
		if o.Available || field.Identifier {
			continue
		}
		if o.HasTransitions || o.Transitions != ([16]float32{}) {
			t.Fatal("unavailable field exported transitions")
		}
		unavailable++
	}
	if unavailable != initial.Unavailable+initial.Scalars {
		t.Fatalf("unavailable %d, expected %d", unavailable, initial.Unavailable+initial.Scalars)
	}
	cfg.Selection = ragel.RegionSelection{MaxK: 32}
	raw := []byte("GET /?v=blue%20sky&k=7 HTTP/1.1\r\nHost: test.invalid\r\nCookie: note=blue%20sky; c=20%\r\n\r\n")
	for _, m := range []*secvec.HTTPSemanticRankModel{seq, wire, seq} {
		_, q, err := d.DetectSemanticResultInto(raw, cfg, nil, &w, secvec.HTTPInputComplete, m)
		if err != nil || q.Scored == 0 {
			t.Fatalf("control %v %+v", err, q)
		}
		selection := w.Selection()
		if len(selection.Fields) == 0 || len(selection.Spans) == 0 {
			t.Fatal("missing selection")
		}
		available := 0
		for i, field := range selection.Fields {
			o, ok := w.FieldObservation(i + 1)
			if !ok || o.Index != field.Index {
				t.Fatal("field identity lost")
			}
			if o.Available {
				available++
			}
			if o.HasTransitions != (o.Available && m == seq) || !o.HasTransitions && o.Transitions != ([16]float32{}) {
				t.Fatal("inactive transitions visible")
			}
		}
		if available != q.Scored {
			t.Fatalf("scored %d available %d", q.Scored, available)
		}
		for _, i := range []int{-1, 0, len(selection.Fields) + 1} {
			if _, ok := w.FieldObservation(i); ok {
				t.Fatal("invalid rank accepted")
			}
		}
		fresh := w.Selection()
		selection.Fields[0].Index = -1
		selection.Spans[0].Start = -2
		if !reflect.DeepEqual(fresh, w.Selection()) {
			t.Fatal("snapshot aliases a live result")
		}
		if n := testing.AllocsPerRun(40, func() {
			if _, ok := w.FieldObservation(1); !ok {
				t.Fatal("lost first rank")
			}
		}); n != 0 {
			t.Fatalf("observation cost %.2f allocations", n)
		}
	}
	if _, _, err = d.DetectSemanticResultInto(raw, cfg, nil, &w, secvec.HTTPInputComplete, nil); err == nil {
		t.Fatal("invalid model accepted")
	}
	if _, ok := w.FieldObservation(1); ok || len(w.Selection().Fields) != 0 || len(w.Selection().Spans) != 0 {
		t.Fatal("prior result visible after failed request")
	}
}
