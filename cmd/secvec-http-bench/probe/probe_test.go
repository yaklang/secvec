//go:build secvec_observe

package probe

import "testing"

func TestNestedScopes(t *testing.T) {
	Start("warm", 1).Stop()
	Begin()
	a := Start("root", 10)
	b := Start("callback", 3)
	b.Stop()
	a.Stop()
	RawStart(10, 4)
	NativeAdvance(4, 7, 10)
	NativeAdvance(7, 7, 10)
	r := End().(Report)
	p, c := r.Timings["root"], r.Timings["callback"]
	if p.InclusiveNs != p.SelfNs+c.SelfNs || r.Timings["warm"] != nil ||
		r.Counts["raw.native_continuation"].Bytes != 3 || r.Counts["raw.native_no_progress"].Bytes != 0 {
		t.Fatal("bad nested timing or continuation accounting")
	}
}

func TestRepeatedVisitIdentity(t *testing.T) {
	b := []byte("xxabcc")
	norm := []byte("abcc")
	BeginPasses()
	for i := 0; i < 2; i++ {
		req := Request(b)
		for j := 0; j < 2; j++ {
			f := Field(j, b[2:], norm)
			IndexByte("row", b[2:], 'b')
			IndexByte("row", b[2:], 'c')
			IndexByte("row", b[2:], 'b')
			IndexByte("row", norm, 'b')
			LastIndexByte("row", b[2:], 'b')
			Visit("plan", []byte("different"), "query")
			f.Leave()
		}
		req.Done()
	}
	v := visits["index_byte"]
	if v.Calls != 16 || v.Repeats != 4 || v.RepeatedBytes != 16 || v.RepeatedSearchedBytes != 8 ||
		v.SearchedBytes != 36 || visits["index_byte.norm"].Repeats != 0 ||
		visits["plan"].Unidentified != 4 || visits["plan"].Repeats != 0 || visits["last_index_byte"].SearchedBytes != 12 {
		t.Fatalf("visit accounting %+v", v)
	}
	EndPasses()
	if len(seen) != 0 || ctx.wire != nil {
		t.Fatal("request retained")
	}
}

func TestDerivedViewIdentity(t *testing.T) {
	wire := []byte("ab%2Bcab%2Bc")
	raw := wire[:6]
	n := []byte("ab+c")
	b64 := []byte("ab+c")
	buf := []byte("ab+c")
	BeginPasses()
	q := Request(wire)
	h := Tracks(0, raw, n, b64)
	Bind(Percent, "strict", raw, buf)
	for _, b := range [][]byte{n, b64, buf} {
		Extent("name", b, 1, 2)
		Extent("name", b, 1, 2)
		Extent("name", b, 1, 4)
	}
	Bind(Percent, "permissive", raw, buf)
	Extent("name", buf, 1, 2)
	Bind(Form, "strict", raw, buf)
	Extent("name", buf, 1, 2)
	Bind(JSON, "text", raw, buf)
	Extent("name", buf, 1, 2)
	h.Leave()
	// The lane and index are recycled at a different input position.
	h = Tracks(0, wire[6:], n, b64)
	Bind(Percent, "strict", wire[6:], buf)
	Extent("name", buf, 1, 2)
	Bind(Form, "strict", wire[6:8], buf)
	Extent("name", buf, 1, 2)
	h.Leave()
	Extent("name", buf, 1, 2)
	q.Done()
	if a := visits["name"]; a.Calls != 15 || a.Repeats != 4 || a.Unidentified != 1 || a.RepeatedSearchedBytes != 8 ||
		visits["name.form"].Repeats != 0 || visits["name.json"].Repeats != 0 ||
		visits["name.norm"].Repeats != 1 || visits["name.b64"].Repeats != 1 || visits["name.percent"].Repeats != 2 {
		t.Fatalf("unexpected view attribution: %+v", a)
	}
	EndPasses()
}

func TestRawLedgerAtEveryCut(t *testing.T) {
	for initial := 0; initial <= 8; initial++ {
		for middle := initial; middle <= 8; middle++ {
			Begin()
			c := RawLane(8, initial)
			c.Native(initial, initial)
			c.Go(initial, middle)
			c.Native(middle, 8)
			c.Finish()
			r := End().(Report).Counts
			if r["raw.native_committed"].Bytes != int64(8-middle+initial) || r["raw.go_committed"].Bytes != int64(middle-initial) {
				t.Fatalf("incorrect prefix accounting %d/%d", initial, middle)
			}
		}
	}
}

func TestRawLedgerRejectsRescan(t *testing.T) {
	for i, exec := range []func(*Cursor){
		func(c *Cursor) { c.Go(0, 2) }, func(c *Cursor) { c.Native(4, 5) },
		func(c *Cursor) { c.Finish() }, func(c *Cursor) { c.Native(3, 6) },
	} {
		func() {
			Begin()
			defer End()
			defer func() {
				if recover() == nil {
					t.Errorf("invalid cursor accepted %d", i)
				}
			}()
			c := RawLane(5, 3)
			exec(&c)
		}()
	}
}
