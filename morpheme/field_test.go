package morpheme

import (
	"strings"
	"testing"
)

func TestLiteralProofAndViewPrefix(t *testing.T) {
	ws := NewWorkspace()
	n := "3758629016738123467123876789123456789"
	for _, tc := range []struct {
		expr string
		want EvalTruth
	}{
		{n + "0=" + n + "0", TruthConstantTrue},
		{n + "0=" + n + "1", TruthOverflow}, // equal key, different witness
		{n + "0=" + strings.Repeat("0", 22) + n + "0", TruthConstantTrue},
		{"-" + n + "0<" + n + "0", TruthConstantTrue},
		{strings.Repeat("9", 90) + "=" + strings.Repeat("9", 90), TruthOverflow},
		{"-0x10 < -14", TruthConstantTrue},
		{"-0x8000000000000000 < 15", TruthConstantTrue},
		{"0x10000000000000000=18446744073709551616", TruthConstantTrue},
		{"9223372036854775807+1=0", TruthOverflow},
		{"0x24 = 36", TruthConstantTrue},
		{"1+%32=3", TruthConstantTrue},
		{"1+２=３", TruthConstantTrue},
		{"1+2%3D3", TruthConstantTrue},
		{"3.2.7=1.0.0", TruthUnknown},
		{"1.12345678900001=1.12345678900002", TruthOverflow},
		{"1e999=9e999", TruthOverflow},
		{"1e-999=0", TruthOverflow},
		{"42+1=44", TruthConstantFalse},
	} {
		for _, chunk := range []int{1, 7, len(tc.expr)} {
			ws.Reset(DefaultConfig())
			for i := 0; i < len(tc.expr); i += chunk {
				ws.FeedChunk([]byte(tc.expr[i:min(i+chunk, len(tc.expr))]))
			}
			ws.Finish()
			c := ws.EffectiveComposites()
			if len(c) == 0 || c[len(c)-1].Truth != tc.want || ws.Status.HasOverflow() {
				t.Errorf("expr=%q chunk=%d want %d, got %+v status=%d", tc.expr, chunk, tc.want, c, ws.Status)
				break
			}
		}
	}
}

func TestTransportFlushesEveryKindOfCarry(t *testing.T) {
	ws := NewWorkspace()
	for _, p := range []struct{ a, b string }{
		{"12'", "23=23"}, {"a/*", "*/ 23=23"}, {"9+", "-1=2"}, {"%2", "3=3"},
		{"( (", "1+2=3"}, {strings.Repeat(string(rune(96)), 3) + "\n", "90=90"},
		{string([]byte{0xc2}), string([]byte{0x85}) + "4=4"},
	} {
		ws.Reset(DefaultConfig())
		ws.FeedChunk([]byte(p.a))
		ws.InsertTransportBoundary()
		ws.FeedChunk([]byte(p.b))
		ws.Finish()
		solo := NewWorkspace()
		solo.Scan([]byte(p.b), DefaultConfig())
		for _, x := range ws.EffectiveIslands() {
			if x.RawStart < uint32(len(p.a)) && x.RawEnd > uint32(len(p.a)) || x.FieldID == 1 && x.FragMask&^solo.EffectiveFragments() != 0 {
				t.Fatalf("carry from %q to %q: %+v", p.a, p.b, x)
			}
		}
		want := solo.EffectiveComposites()
		for _, c := range ws.EffectiveComposites() {
			if c.FieldID != 1 {
				continue
			}
			c.FieldID = 0
			c.RawStart -= uint32(len(p.a))
			c.RawEnd -= uint32(len(p.a))
			if len(want) == 0 || c != want[0] {
				t.Fatalf("foreign context %+v for %q, %q; isolated %+v", c, p.a, p.b, want)
			}
			want = want[1:]
		}
		if len(want) > 0 {
			t.Fatalf("lost %q after %q: %+v", p.b, p.a, want)
		}
	}
}

func TestDecodedQuoteKeepsOriginalHalfOpenSpan(t *testing.T) {
	w := NewWorkspace()
	for _, q := range []string{"%27", "＇", `\u0027`} {
		b := []byte("42" + q + " ")
		w.Scan(b, DefaultConfig())
		a := w.DerivedAtoms()
		if len(a) != 2 || a[1].Kind != AtomQuote || a[1].RawStart != 2 || int(a[1].RawEnd) != len(b)-1 || a[1].Transform == 0 {
			t.Errorf("decoded delimiter %q: %+v", q, a)
		}
	}
}
