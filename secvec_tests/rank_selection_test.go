package secvec_tests

import (
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
)

func TestRankSelectionOwnsOnlyCommittedCoordinates(t *testing.T) {
	model, err := secvec.DecodePayloadRankModel(rankFixture(42))
	if err != nil {
		t.Fatal(err)
	}
	var disabled *secvec.PayloadRankModel
	if disabled.SyntaxOptions() != (ragel.SyntaxOptions{}) || new(secvec.PayloadRankModel).SyntaxOptions() != (ragel.SyntaxOptions{}) {
		t.Fatal("missing model enabled syntax")
	}
	var rows secvec.PayloadRankSelection
	for i := 0; i < 5; i++ {
		x := secvec.PayloadStructure{Offset: i * 8, Length: 8}
		x.Lexical[42] = float32(i % 2)
		x.Structure.Sequence[92] = 1
		rows.Observe(i, &x)
		rows.Retain(1, 2)
		x = secvec.PayloadStructure{}
	}
	for _, id := range []int{1, 2, 4} {
		rank, e := rows.Score(id, model)
		if e != nil || !rank.Available || rank.Index != id || rank.Offset != 8*id || rank.Length != 8 || (rank.Margin > 0) != (id%2 == 1) {
			t.Fatalf("lost segment %d: %+v %v", id, rank, e)
		}
	}
	for _, id := range []int{-1, 0, 3, 5} {
		if r, e := rows.Score(id, model); e == nil || r.Available {
			t.Fatalf("unretained segment %d returned %+v", id, r)
		}
	}
	for _, m := range []*secvec.PayloadRankModel{nil, {}} {
		if r, e := rows.Score(1, m); e == nil || r.Available {
			t.Fatal("scored without a model")
		}
	}
	rows.Reset()
	if r, e := rows.Score(1, model); e == nil || r.Available {
		t.Fatal("retained a previous document")
	}
}

func TestRankSelectionFirstSourceWinner(t *testing.T) {
	m, err := secvec.DecodePayloadRankModel(rankFixture(42))
	if err != nil {
		t.Fatal(err)
	}
	var rows secvec.PayloadRankSelection
	s := secvec.PayloadStructure{Offset: 23, Length: 2}
	s.Structure.Sequence[92] = 1
	rows.Observe(0, &s)
	rows.Retain(-1, 0)
	s.Offset = 25
	rows.Observe(1, &s)
	for _, missing := range []bool{false, true} {
		if missing {
			rows.Observe(2, nil)
		}
		r, e := rows.Score(0, m)
		if e != nil || !r.Available || r.Index != 0 || r.Offset != 23 {
			t.Errorf("empty slot shadowed the first segment: %+v %v", r, e)
		}
	}
}
