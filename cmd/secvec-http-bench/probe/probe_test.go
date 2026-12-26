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
