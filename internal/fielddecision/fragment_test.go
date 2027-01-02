package fielddecision

import "testing"

func TestCookieFragmentFacts(t *testing.T) {
	for _, tc := range []struct {
		width                        int
		terminal, simple, delay, cue bool
		want                         FragmentResult
	}{
		{2, true, true, false, true, FragmentAbsent},
		{3, true, true, false, false, FragmentPresent},
		{8, false, true, false, false, FragmentAbsent},
		{8, true, false, false, false, FragmentAbsent},
		{6, false, false, true, true, FragmentNeedsCompound},
		{7, false, false, true, true, FragmentPresent},
		{12, false, false, true, true, FragmentPresent},
		{13, false, false, true, true, FragmentNeedsCompound},
		{128, true, true, false, true, FragmentPresent},
		{129, true, true, false, true, FragmentNeedsCompound},
		{512, false, false, false, true, FragmentNeedsCompound},
		{513, false, false, false, true, FragmentAbsent},
	} {
		f := CookieFragment{Start: 27, End: 27 + tc.width, Equal: -1, Terminal: tc.terminal, Simple: tc.simple, Delay: tc.delay, CompoundCue: tc.cue}
		if got := DecideCookieFragment(f); got != tc.want {
			t.Fatalf("width %d: got %d want %d", tc.width, got, tc.want)
		}
		f.First = true
		if DecideCookieFragment(f) != FragmentAbsent {
			t.Fatal("first fragment gained a terminal role")
		}
		f.First = false
		f.Equal = f.Start
		if DecideCookieFragment(f) != FragmentAbsent {
			t.Fatal("empty name gained a terminal role")
		}
	}
	for _, n := range []int{3, 4, 64, 65} {
		f := CookieFragment{Start: 2, End: n + 2, Equal: -1, Joined: true}
		if (DecideCookieFragment(f) == FragmentNeedsCompound) != (n >= 4 && n <= 64) {
			t.Fatalf("joined fragment boundary at width %d", n)
		}
	}
}

func TestCookieOperandPlan(t *testing.T) {
	for _, tc := range []struct {
		f    CookieOperands
		want OperandPlan
	}{
		{CookieOperands{Width: 2, Staged: true}, 0},
		{CookieOperands{Width: 3, Joined: true, Launch: true}, 0},
		{CookieOperands{Width: 4, Joined: true, Launch: true}, CheckJoin},
		{CookieOperands{Width: 5, Launch: true}, 0},
		{CookieOperands{Width: 6, Launch: true}, CheckLaunch},
		{CookieOperands{Width: 64, Launch: true, Joined: true}, CheckJoin | CheckLaunch},
		{CookieOperands{Width: 65, Launch: true, Joined: true}, CheckLaunch},
		{CookieOperands{Width: 128, Redirect: true, Launch: true}, OperandPresent},
		{CookieOperands{Width: 129, Redirect: true, Launch: true}, CheckRedirect | CheckLaunch},
		{CookieOperands{Width: 512, Wrapper: true, Ping: true, Transfer: true}, CheckWrapper | CheckPing | CheckTransfer},
		{CookieOperands{Width: 512, Staged: true, Launch: true}, OperandPresent},
		{CookieOperands{Width: 513, Staged: true, Redirect: true, Wrapper: true}, 0},
	} {
		if got := PlanCookieOperands(tc.f); got != tc.want {
			t.Fatalf("width %d: got plan %d, want %d", tc.f.Width, got, tc.want)
		}
	}
}
