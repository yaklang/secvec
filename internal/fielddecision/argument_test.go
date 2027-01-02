package fielddecision

import "testing"

func TestArgumentPolicy(t *testing.T) {
	for _, tc := range []struct {
		f       ArgumentFacts
		want    int32
		decoded bool
	}{
		{ArgumentFacts{Raw: CommandArgument, Derived: PipelineArgument, HasDerived: true}, CommandArgument, false},
		{ArgumentFacts{Derived: ExpressionArgument}, 0, false},
		{ArgumentFacts{Raw: -1, Derived: AddressArgument, HasDerived: true}, AddressArgument, true},
		{ArgumentFacts{Raw: 7, Derived: 9, HasDerived: true}, 0, false},
	} {
		if r, b := tc.f.Selected(); r != tc.want || b != tc.decoded {
			t.Fatal(tc, r, b)
		}
	}
	for i := 0; i < 1<<8; i++ {
		c := PayloadContext{Alerted: i&1 != 0, Vetoed: i&2 != 0, Quoted: i&4 != 0, HasFence: i&8 != 0, WireWidth: 8,
			ViewWidth: 8 + (i & 16), Scanned: 8 + (i & 32), Nulls: i & 64, High: i & 128}
		if c.AllowsArgument() != (i == 0) {
			t.Fatal(i, c)
		}
	}
}
