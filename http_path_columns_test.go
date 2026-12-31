package secvec

import (
	"github.com/yaklang/secvec/plans"
	"github.com/yaklang/secvec/vecplan"
	"math"
	"slices"
	"testing"
)

func TestCommittedPathColumnSpelling(t *testing.T) {
	var k parameterKeys
	for _, line := range []string{"/v1/000201/699/11", "https://example.test/v1/000201/699/11", "/notes with spaces/000201/699/11"} {
		k.begin()
		d := dissectHTTPColumns([]byte("GET "+line+"?k=one HTTP/1.1\r\nHost: example.test\r\n\r\n"), nil, FlowMeta{}, nil, &k)
		k.complete(d.Params)
		var parts []string
		for i, f := range d.Params {
			if f.Location != LocPath {
				continue
			}
			parts = append(parts, f.Value)
			var want vecplan.LexicalKeys
			want.Collect([]byte(f.Value))
			if !slices.Equal(k.columns.rows[i], want.Index[:want.Count]) {
				t.Fatalf("row %d missing committed keys", i)
			}
			v := EmbedPayload2x([]byte(f.Value))
			// The public slot adds the message context to a complete text projection.
			// Assert both the raw coordinates and the location-specific HTTP block.
			if d.Vec2x[Dim2xHasHTTPCtx] != 1 || d.Vec2x[Dim2xHTTPPathDepth] != .5 || d.Vec2x[Dim2xHTTPPathDynRatio] != .75 {
				t.Fatal("route context missing")
			}
			stampHTTPContext(&v, .2, (*[40]float32)(d.Vec2x[88:]))
			for j, b := range v {
				if math.Float32bits(f.Vec2x[j]) != math.Float32bits(b) {
					t.Fatalf("slot %d dimension %d", i, j)
				}
			}
		}
		if !slices.Equal(parts, []string{"000201", "699", "11"}) || k.failed != 0 || k.separate != 0 {
			t.Fatalf("operands %v failed %d late %d", parts, k.failed, k.separate)
		}
	}
}

func TestCommittedPathColumnVersionBoundary(t *testing.T) {
	for _, target := range []string{"/a ht/story/42?q=2", "/a HTT/s/2?q=one two&z=T", "/a  b/1?q=zero HT&two=ok", "/a/%2F/1?q=zero+HT"} {
		raw := "GET " + target + " HTTP/1.1\r\nHost: example.test\r\n\r\n"
		var s FieldSession
		var want [][3]int
		for cut := 0; cut <= len(raw); cut++ {
			var got [][3]int
			var version bool
			if err := s.ResetHTTP(plans.FlowRequest, 0, func(r FieldResult) {
				f := &r.Facts
				if r.Identity.Part == plans.FlowProtocol {
					version = raw[f.RawStart:f.RawEnd] == "HTTP/1.1" && f.RawStart == 5+len(target)
				}
				got = append(got, [3]int{int(r.Identity.Part), f.RawStart, f.RawEnd})
			}); err != nil {
				t.Fatal(err)
			}
			b := []byte(raw)
			if _, err := s.Feed(b[:cut], false); err != nil {
				t.Fatal(err)
			}
			clear(b[:cut])
			if _, err := s.Feed(b[cut:], true); err != nil {
				t.Fatal(err)
			}
			if cut == 0 {
				want = got
			}
			if !version || !slices.Equal(got, want) {
				t.Fatalf("cut %d version %t fields %v", cut, version, got)
			}
		}
	}
}
