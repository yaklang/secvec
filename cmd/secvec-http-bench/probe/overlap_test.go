//go:build secvec_observe

package probe

import (
	"bytes"
	"encoding/json"
	"testing"
)

func TestWalksAcrossOperatorsAndMessages(t *testing.T) {
	b := []byte("az01234567yz")
	BeginPasses()
	for range 2 {
		q := Request(b)
		stage := Enter("protocol")
		Prefix("line", b, 5)
		raw := b[2:10]
		f := Field(1, raw, nil)
		Role("query", "pre")
		// A wrapper and multiple products of one loop add no walks.
		Visit("wrapper", raw, 1)
		Visit("projection", raw, 2)
		IndexByte("lookup", raw, '3')
		f.Leave()
		f = Field(1, raw, nil)
		Role("query", "field")
		IndexByte("lookup", raw, '3')
		Extent("plan", raw[2:], 1, 4)
		LastIndexByte("tail", raw, '6')
		f.Leave()
		stage.Leave()
		q.Done()
	}
	o := walks.OverlapReport
	v := visits["index_byte"]
	EndPasses()
	// In each field: [0,4) twice, [2,6), [6,8). A suffix counted as
	// a prefix would leave a two-byte hole. The wire starts two bytes earlier.
	c := o.Fields
	if c.Groups != 2 || c.Intervals != 8 || c.LogicalBytes != 28 || c.UnionBytes != 16 ||
		c.SameOperatorExtraBytes != 8 || c.CrossOperatorExtraBytes != 4 ||
		c.MultiOperatorBytes != 4 || *c.Intensity != 1.75 || v.Repeats != 2 {
		t.Fatalf("field partition %+v, visits %+v", c, v)
	}
	w := o.Wire
	if w.Messages != 2 || w.InputBytes != 24 || w.Protocol.UnionBytes != 10 || w.Field.UnionBytes != 16 ||
		w.IntersectionBytes != 6 || w.Combined.UnionBytes != 20 || w.Combined.LogicalBytes != 38 ||
		o.Measured["last_index_byte.suffix"].Bytes != 4 || len(o.Measured) != 4 {
		t.Fatalf("wire partition %+v", w)
	}
}

func TestFieldRolePolicyAndSourceIsolation(t *testing.T) {
	b := []byte("same-same")
	raw := b[:4]
	norm, b64, tmp := []byte("tone"), []byte("tone"), []byte("tone")
	BeginPasses()
	q := Request(b)
	for _, k := range []struct {
		slot int
		role string
		data []byte
	}{
		{0, "key", raw}, {1, "key", raw}, {0, "pair", raw}, {0, "key", b[5:]},
		{0, "key", []byte("same")}, {0, "key", []byte("same")},
	} {
		f := Field(k.slot, k.data, nil)
		Role(k.role, "field")
		IndexByte("lookup", k.data, 'e')
		f.Leave()
	}
	f := Tracks(0, raw, norm, b64)
	Role("key", "field")
	// A borrowed physical subrange keeps its original coordinates.
	Bind(Percent, "direct", raw, raw[1:])
	Prefix("other", raw[1:], 2)
	Prefix("other", norm, 4)
	Prefix("other", b64, 4)
	for _, d := range []struct {
		kind   viewID
		policy string
	}{
		{Percent, "one"}, {Percent, "two"}, {Form, "one"}, {JSON, "one"},
	} {
		Bind(d.kind, d.policy, raw, tmp)
		Prefix("other", tmp, 4)
	}
	f.Leave()
	q.Done()
	o := walks.OverlapReport
	v := visits["index_byte"]
	EndPasses()
	if v.Repeats != 0 || o.Fields.Groups != 12 || o.Fields.LogicalBytes != 50 ||
		o.Fields.UnionBytes != 48 || o.Fields.CrossOperatorExtraBytes != 2 ||
		o.Wire.DetachedRawBytes != 8 || o.Wire.Field.LogicalBytes != 18 ||
		o.Wire.Field.UnionBytes != 8 || o.ByRoleView["key.percent"].Groups != 2 {
		t.Fatalf("identity or physical mapping lost: %+v", o)
	}
}

func TestSparseWalkKeepsHolesAndUnionsItsOwnProbes(t *testing.T) {
	b := []byte("abcdefghijklmnop")
	BeginPasses()
	q := Request(b)
	f := Field(2, b, nil)
	Role("form", "field")
	var s Search
	for _, r := range []interval{{11, 13}, {2, 4}, {3, 5}, {9, 10}, {10, 11}, {2, 3}, {12, 14}} {
		s.Range(r.lo, r.hi)
	}
	s.Finish("search", b, "selector")
	Prefix("gap", b[5:], 4)
	Suffix("tail", b[:13], 2)
	f.Leave()
	q.Done()
	o := walks.OverlapReport
	v := visits["search"]
	EndPasses()
	if c := o.Fields; c.LogicalBytes != 14 || c.UnionBytes != 12 || c.CrossOperatorExtraBytes != 2 ||
		c.SameOperatorExtraBytes != 0 || c.Intervals != 4 || v.SearchedBytes != 8 ||
		*o.Measured["search.sparse"] != (Count{Calls: 1, Bytes: 8}) {
		t.Fatalf("discontinuous search %+v", c)
	}
}

func TestCommitsAndUnknownsDoNotImplyWalks(t *testing.T) {
	b := []byte("untouched-words")
	BeginPasses()
	q := Request(b)
	Prefix("outside", b, 3)
	f := Field(0, b, nil)
	Role("cookie", "field")
	c := RawLane(12, 4)
	c.Native(4, 4)
	c.Go(4, 5)
	c.Native(5, 12)
	c.Finish()
	CommittedExtent("local.reduce", b, "hidden-selector", 7)
	Unknown("summary", len(b))
	Prefix("temporary", []byte("abcd"), 4)
	Visit("wrapper", b, "hidden-selector")
	f.Leave()
	q.Done()
	o := walks.OverlapReport
	reduced := visits["local.reduce"]
	report := EndPasses()
	if reduced.SearchedBytes != 0 || o.Fields.Intensity != nil || o.Wire.Combined.Intensity != nil || len(o.Measured) != 0 ||
		o.Excluded["raw.native.committed"].Bytes != 11 || o.Excluded["raw.go.committed"].Bytes != 1 ||
		o.Excluded["local.reduce.committed"].Bytes != 7 || o.Excluded["summary.unknown_extent"].Bytes != int64(len(b)) ||
		o.Excluded["temporary.unidentified"].Bytes != 4 || o.Excluded["outside.unscoped"].Bytes != 3 {
		t.Fatalf("excluded accounting %+v", o)
	}
	out, err := json.Marshal(report)
	if err != nil || bytes.Contains(out, b) || bytes.Contains(out, []byte("hidden-selector")) ||
		walks != nil || ctx.live || ctx.raw != nil {
		t.Fatal("retained or exposed request data")
	}
}

func TestWalkBudgetDropsWholeSearchAndResets(t *testing.T) {
	b := make([]byte, 2*maxSearchRanges+2)
	BeginPasses()
	q := Request(b)
	f := Field(0, b, nil)
	var s Search
	for i := 0; i <= maxSearchRanges; i++ {
		s.Range(2*i, 2*i+1)
	}
	s.Finish("seek", b, nil)
	walks.used = maxIntervals - 1
	var gap Search
	gap.Range(0, 1)
	gap.Range(2, 3)
	gap.Finish("seek", b, nil)
	f.Leave()
	q.Done()
	q = Request(b)
	f = Field(0, b, nil)
	Prefix("resume", b, 4)
	Prefix("resume", b[4:], 3)
	f.Leave()
	q.Done()
	o := walks.OverlapReport
	EndPasses()
	if o.Excluded["seek.sparse_limited"].Bytes != int64(len(b)) || o.Excluded["seek.limited"].Bytes != 2 ||
		o.Fields.UnionBytes != 7 || o.Fields.LogicalBytes != 7 || *o.Fields.Intensity != 1 {
		t.Fatalf("invalid bounds or continuation %+v", o)
	}
}

func TestSparseShortCircuitAndSameOperatorDifferentSelectors(t *testing.T) {
	raw := []byte("book shelf")
	BeginPasses()
	q := Request(raw)
	f := Field(0, raw, nil)
	Role("query", "field")
	for _, first := range []byte{'A', 'b'} {
		var s Search
		part := raw[2:]
		// Only the second search reaches the last byte.
		_ = raw[s.Index(0, 0)] == first && part[s.Index(2, len(part)-1)] == 'f'
		s.Finish("seek", raw, first)
	}
	f.Leave()
	q.Done()
	v := visits["seek"]
	c := walks.Fields
	EndPasses()
	if c.LogicalBytes != 3 || c.UnionBytes != 2 || c.SameOperatorExtraBytes != 1 ||
		c.CrossOperatorExtraBytes != 0 || v.Repeats != 0 || v.SearchedBytes != 3 {
		t.Fatalf("short circuit or selector accounting: %+v %+v", c, v)
	}
}
