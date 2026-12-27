package fielddecision

import "testing"

func TestResolvePhraseIsScoped(t *testing.T) {
	for _, p := range []OperandPlan{0, OperandPresent, CheckLaunch, CheckWrapper, CheckLaunch | CheckJoin, CheckRedirect, CheckWrapper | CheckLaunch} {
		for _, hit := range []bool{true, false} {
			if ResolvePhrase(p, false, hit) != p {
				t.Fatal("uncommitted phrase affected plan", p, hit)
			}
			want := p
			if p == CheckLaunch || p == CheckWrapper {
				want = 0
				if hit {
					want = OperandPresent
				}
			}
			if ResolvePhrase(p, true, hit) != want {
				t.Fatal("incorrect resolution", p, hit)
			}
		}
	}
}
