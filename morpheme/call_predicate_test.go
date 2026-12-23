package morpheme

import "testing"

func TestCallPredicateBindings(t *testing.T) {
	w := NewWorkspace()
	for _, tc := range []struct {
		s                   string
		depth, args         uint8
		named, escape, proj bool
	}{
		{"item=7 AND size(source())>12", 2, 0, true, false, false},
		{"item=7' AND map(piece(source(),2,3))>=17-- -", 3, 2, true, true, false},
		{"item=9 OR map((SELECT source()))<=16", 2, 0, true, false, true},
		{"11' OR map(source())=3", 2, 0, false, true, false},
	} {
		for i := 0; i <= len(tc.s); i++ {
			w.Reset(DefaultConfig())
			w.FeedChunk([]byte(tc.s[:i]))
			w.FeedChunk([]byte(tc.s[i:]))
			w.Finish()
			c, ok := w.EffectiveCallPredicate()
			if !ok || c.Depth != tc.depth || c.Parameters != tc.args || c.NamedInput != tc.named || c.Escaped != tc.escape || c.Projection != tc.proj ||
				!w.IdentifierIs(c.Leaf, "source") || c.RawStart != 0 || c.RawEnd > uint32(len(tc.s)) {
				t.Fatalf("value %q at %d, ok=%t depth=%d params=%d entry=%t proj=%t", tc.s, i, ok, c.Depth, c.Parameters, c.Escaped, c.Projection)
			}
		}
	}
	for _, s := range []string{
		"label=7 AND size(source)>12", "item=7 AND size(source())>12 extra",
		"item=7 AND size(source())>column", "item=7 AND size(source(),name())>12",
		"item=7 AND size(source()>12", "item=7 AND size(source()))>12",
		"item=7 AND size(source(),)>12", "item=7 AND size(source())>",
		"item=7 AND size(source())>12 OR other()", "size(source())>12",
	} {
		w.Scan([]byte(s), DefaultConfig())
		if _, ok := w.EffectiveCallPredicate(); ok {
			t.Errorf("invalid binding for %q", s)
		}
	}
	w.Reset(DefaultConfig())
	w.FeedChunk([]byte("item=7 AND size("))
	w.InsertTransportBoundary()
	w.FeedChunk([]byte("source())>12"))
	w.Finish()
	if _, ok := w.EffectiveCallPredicate(); ok {
		t.Fatal("bound separate fields")
	}
}

func TestProjectedRowStaysWithinCall(t *testing.T) {
	w := NewWorkspace()
	const s = "18 OR measure(slice((SELECT value FROM records LIMIT 2),3,5))<41"
	for i := 0; i <= len(s); i++ {
		w.Reset(DefaultConfig())
		w.FeedChunk([]byte(s[:i]))
		w.FeedChunk([]byte(s[i:]))
		w.Finish()
		c, ok := w.EffectiveCallPredicate()
		if !ok || !c.Row || !c.Projection || c.Depth != 2 || c.Parameters != 2 ||
			!w.IdentifierIs(c.Source, "records") || !w.IdentifierIs(c.Leaf, "value") ||
			!w.IdentifierIs(c.Modifier, "LIMIT") || c.RawStart != 0 || int(c.RawEnd) != len(s) {
			t.Fatalf("bad projected operand at %d: ok=%v depth=%d", i, ok, c.Depth)
		}
	}
	for _, x := range []string{
		"18 OR measure((SELECT value FROM))<41",
		"18 OR measure((SELECT value FROM records LIMIT n))<41",
		"18 OR measure((SELECT value FROM records,x))<41",
		"18 OR measure((SELECT value FROM records)<41",
		"18 OR measure((SELECT value FROM records),other())<41",
	} {
		w.Scan([]byte(x), DefaultConfig())
		if _, ok := w.EffectiveCallPredicate(); ok {
			t.Errorf("invalid binding for %q", x)
		}
	}
	w.Reset(DefaultConfig())
	w.FeedChunk([]byte("18 OR measure((SELECT value"))
	w.InsertTransportBoundary()
	w.FeedChunk([]byte(" FROM records))<41"))
	w.Finish()
	if _, ok := w.EffectiveCallPredicate(); ok {
		t.Fatal("joined two fields")
	}
}

func TestIdentifierFoldIsExplicit(t *testing.T) {
	w := NewWorkspace()
	w.Scan([]byte("item=7 AND Measure(Origin())>12"), DefaultConfig())
	c, ok := w.EffectiveCallPredicate()
	if !ok || !w.IdentifierIsFold(c.Outer, "measure") || !w.IdentifierIs(c.Outer, "Measure") || w.IdentifierIs(c.Outer, "measure") || w.IdentifierIsFold(c.Leaf, "measure") || w.IdentifierIsFold(c.Leaf, "orig") {
		t.Fatal("folded comparison must preserve exact identity")
	}
}

func TestSealedIdentifierScope(t *testing.T) {
	w := NewWorkspace()
	push := func() {
		w.Reset(DefaultConfig())
		w.FeedChunk([]byte("item=7 AND Measure(Origin())>12"))
		w.InsertTransportBoundary()
	}
	push()
	w.Finish()
	c, ok := w.EffectiveCallPredicate()
	if !ok || !w.IdentifierIsFold(c.Outer, "measure") || !w.IdentifierIs(c.Leaf, "Origin") || w.lanes[0].symbolCount != 0 {
		t.Fatal("terminal symbols missing or active")
	}
	push()
	w.FeedChunk([]byte(" "))
	w.Finish()
	if w.IdentifierIsFold(c.Outer, "measure") {
		t.Fatal("a subsequent field cannot use a sealed name")
	}
	push()
	w.FeedChunk([]byte("item=7 AND Measure(Origin())>12"))
	w.InsertTransportBoundary()
	w.Finish()
	if w.IdentifierIsFold(c.Outer, "measure") {
		t.Fatal("two fields cannot share a lookup")
	}
	w.Reset(DefaultConfig())
	w.InsertTransportBoundary()
	w.Finish()
	if w.IdentifierIs(c.Leaf, "Origin") {
		t.Fatal("stale name after reset")
	}
}
