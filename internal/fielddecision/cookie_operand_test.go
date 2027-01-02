package fielddecision

import "testing"

func TestCookieOperandWidth(t *testing.T) {
	for _, n := range []int{3, 128, 129, 512, 513} {
		for _, fits := range []bool{false, true} {
			f := CookieOperands{Width: n, Redirect: true, Launch: true}
			d := CookieOperandDetail{LeftWithinLimit: fits}
			got := ResolveCookieOperands(f, d)
			want := OperandPresent
			if n > 512 {
				want = 0
			} else if n > 128 && !fits {
				want = CheckLaunch
			}
			if got != want {
				t.Fatalf("width %d, witness %v: got %v want %v", n, fits, got, want)
			}
		}
	}
}

func TestCookieOperandResolution(t *testing.T) {
	f := CookieOperands{Width: 156, Launch: true, Wrapper: true}
	for i, tc := range []struct {
		detail CookieOperandDetail
		want   OperandPlan
	}{
		{CookieOperandDetail{}, CheckLaunch},
		{CookieOperandDetail{Start: 7, End: 157, Launch: true}, CheckLaunch},
		{CookieOperandDetail{Start: 7, End: 7, Launch: true}, CheckLaunch},
		{CookieOperandDetail{Start: 7, End: 12, Launch: true}, 0},
		{CookieOperandDetail{Start: 7, End: 13, Launch: true}, CheckWrapper},
		{CookieOperandDetail{Start: 7, End: 135, Simple: true, Launch: true}, OperandPresent},
		{CookieOperandDetail{Start: 7, End: 136, Simple: true, Launch: true}, CheckWrapper},
		{CookieOperandDetail{Start: 7, End: 136, Staged: true}, OperandPresent},
		{CookieOperandDetail{Direct: true}, OperandPresent},
	} {
		if got := ResolveCookieOperands(f, tc.detail); got != tc.want {
			t.Fatalf("case %d got %d want %d", i, got, tc.want)
		}
	}
}
