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
