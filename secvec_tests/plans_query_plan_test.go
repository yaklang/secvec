package secvec_tests

import (
	"reflect"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
	"github.com/yaklang/secvec/vecplan"
)

func TestQueryUsesAnyText(t *testing.T) {
	const input = "axios(a)=b%26c%3Dd=5&q=&q&=select&&fetch=(b)&a=fetch%28x%29"
	plan, err := ragel.CompileQueryPlan(ragel.FormSpec{})
	if err != nil {
		t.Fatal(err)
	}
	cur := plan.Read([]byte(input))
	var w ragel.FormProjection
	var events []ragel.GrammarEvent
	if err = cur.Project(plans.Query(), offset, &w, func(e ragel.GrammarEvent) { events = append(events, e) }); err != nil {
		t.Fatal(err)
	}
	var pair ragel.FormPair
	var got []ragel.FormEvent
	for cur.Next(&pair, nil) {
		k, v := w.Fields()
		pair.Start += offset
		pair.End += offset
		if pair.Equal >= 0 {
			pair.Equal += offset
		}
		got = append(got, ragel.FormEvent{FormPair: pair, Key: *k, Value: *v, FormDetails: cur.Details(), Projected: true, Status: k.Status | v.Status})
	}
	if len(got) != 7 || got[0].Value.Derived.Bytes != 7 || got[1].Value.Role != plans.QueryValue || got[2].Value.Role != 0 || got[3].Key.Raw.Bytes != 0 || got[4].Key.Raw.Bytes != 0 {
		t.Fatalf("field count or boundaries %d %#v", len(got), got[0])
	}
	if !vecplan.Project(got[0].Key.Raw).Has(vecplan.NetworkCall) || !vecplan.Project(got[6].Value.Derived).Has(vecplan.NetworkCall) || got[5].Value.Raw.Islands != 0 {
		t.Fatal("key, value or field isolation")
	}
	if got[0].Key.RawStart != offset || got[0].Key.RawEnd != offset+8 || got[6].Value.RawEnd != offset+len(input) {
		t.Fatal("offset")
	}
	for cut := 0; cut <= len(input); cut++ {
		var r ragel.FormReader
		var stream []ragel.FormEvent
		var seen []ragel.GrammarEvent
		if err = r.Reset(plan, offset, plans.Query(), func(e ragel.GrammarEvent) { seen = append(seen, e) }); err != nil {
			t.Fatal(err)
		}
		for i, chunk := range [][]byte{[]byte(input[:cut]), []byte(input[cut:])} {
			for {
				var v ragel.FormEvent
				used, ok, e := r.Next(chunk, i == 1, &v)
				if e != nil {
					t.Fatal(e)
				}
				if ok {
					stream = append(stream, v)
				}
				chunk = chunk[used:]
				if len(chunk) == 0 {
					break
				}
				if used == 0 {
					t.Fatal("no progress")
				}
			}
		}
		if !reflect.DeepEqual(got, stream) || !reflect.DeepEqual(seen, events) || w.Stats() != r.Stats() {
			t.Fatalf("cut %d: %d/%d events %d/%d stats %+v/%+v", cut, len(got), len(stream), len(events), len(seen), w.Stats(), r.Stats())
		}
	}
}

func TestMachineAcceptsChild(t *testing.T) {
	input := []byte("GET /?axios(x)=fetch%28a%29&fetch=(b)&p=fetch+(b) HTTP/1.1\r\n\r\n")
	var cur ragel.MachineCursor
	var n int
	if err := cur.Reset(plans.Request(), offset, nil); err != nil {
		t.Fatal(err)
	}
	if err := cur.Observe(func(e ragel.GrammarEvent) {
		if e.Kind != ragel.GrammarRelation {
			return
		}
		if e.Role != plans.QueryName && e.Role != plans.QueryValue {
			t.Fatal(e)
		}
		n++
	}); err != nil {
		t.Fatal(err)
	}
	for i := range input {
		if _, err := cur.Feed(input[i:i+1], i+1 == len(input)); err != nil {
			t.Fatal(err)
		}
	}
	if n != 2 {
		t.Fatal(n)
	}
}
