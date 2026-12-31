package secvec

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/yaklang/secvec/vecplan"
)

func TestCommittedOverflowCompaction(t *testing.T) {
	// A late high score must not reorder two equal earlier candidates or
	// move an unrelated spelling onto the new winner.
	var k parameterKeys
	var v httpParamViews
	var b httpParamBatch
	var d messageDelivery
	b.views = &v
	b.keyPlan = &k
	b.init()
	k.begin()
	for i := 0; i < occurrenceLimit+5; i++ {
		var x PVec2x
		x[DimPrimTautology] = .25
		if i == occurrenceLimit+4 {
			x[DimPrimTautology] = .75
		}
		good, over := b.retainOccurrence(&FieldResult{}, LocQuery, 0, 3, &x)
		if !good || over != (i >= occurrenceLimit) {
			t.Fatal(i)
		}
		s := fmt.Sprint(i)
		b.slots = append(b.slots, httpParamRef{LocQuery, s, s})
		d.params = append(d.params, ParamSlot{Location: LocQuery, Value: s, Vec2x: x})
		v.fields = append(v.fields, httpFieldMeta{rawWidth: i, overflow: over})
		k.sources = append(k.sources, keyOnOperand)
		k.columns.rows = append(k.columns.rows, []uint16{uint16(i)})
	}
	b.finishOccurrences(&d)
	if b.stats.SummarizedFields != 2 || len(d.params) != occurrenceLimit+3 {
		t.Fatal(b.stats.SummarizedFields)
	}
	for i, want := range []int{48, 49, 52} {
		j := occurrenceLimit + i
		if k.columns.rows[j][0] != uint16(want) || d.params[j].Value != fmt.Sprint(want) || b.slots[j].value != fmt.Sprint(want) || v.fields[j].rawWidth != want {
			t.Errorf("at %d expected %d got %d", j, want, k.columns.rows[j][0])
		}
	}
}

func TestCommittedOverflowLateKeys(t *testing.T) {
	var keys parameterKeys
	for _, n := range []int{47, 48, 49, 51, 52, 87, 88, 120, 400, 0} {
		keys.begin()
		req := []byte("GET /?" + strings.Repeat("k=light&", n) + "tail=..%2Fnotes HTTP/1.1\r\nHost: office.example\r\n\r\n")
		got := dissectHTTPColumns(req, nil, FlowMeta{}, nil, &keys)
		clear(req)
		if len(got.Params) != min(n+1, occurrenceLimit+keptRows) || len(keys.sources) != len(got.Params) || got.Params[len(got.Params)-1].Name != "tail" {
			t.Fatalf("n=%d slots=%d keys=%d", n, len(got.Params), len(keys.sources))
		}
		for i, p := range got.Params {
			var ref vecplan.LexicalKeys
			ref.Collect([]byte(p.Value))
			if !slices.Equal(ref.Index[:ref.Count], keys.columns.rows[i]) {
				t.Fatalf("n=%d slot=%d ordered keys", n, i)
			}
		}
	}
}
