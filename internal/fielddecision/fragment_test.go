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
