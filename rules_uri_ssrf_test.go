package secvec

import (
	"strings"
	"testing"
)

func TestRedirectBindingLookahead(t *testing.T) {
	const (
		strong = 1 << iota
		strict
		anyKey
		ambiguous
		auth
		root
	)
	var u uriRedirTrackState
	for _, tt := range []struct {
		in   string
		want int
	}{
		{"goto=HTtp:", strong | anyKey}, // Both "goto=" and its suffix "to=" end here.
		{"goto=https", 0},
		{"goto=ht tp:", 0},
		{"logout?URL=HtTpS:", auth | ambiguous},
		{"logout?URL=HtTpS:/", auth | ambiguous},
		{"logout?URL=HtTpS://", auth | strict | ambiguous},
		{"?logout?URL=/\\", strict | ambiguous},
		{"?URL=//", strict | ambiguous},
		{"URL=//x", ambiguous},
		{"x_continue=http:", anyKey},
		{"xcontinue=http:", 0},
		{"x=HTTP://interact.sh\t\r\n", root},
		{"x=HTTP://interact.sh&", root},
		{"x=HTTP://interact.sh.local", 0},
		{"X=Https://WWW.inTERact.sh#next", root},
		{"x=//www.interact.sh/", 0},
		{"x=HTTP://interact.sh.local?u=//", ambiguous},
		{"sIGNoUT?forward_url=HtTp:", auth | strong}, // '_' is not a boundary for the ambiguous "url=" key.
		{"LOGoff?URL=//", auth | strict | ambiguous},
		{"rediRECT.?u=//", auth | ambiguous},
		{"rediR.?goTO=//", auth | strong | anyKey},
		{"first?logoff?U=//", ambiguous},
		{"signo\x00ut?url=//", strict | ambiguous},
		{"xxredirect_url=//", 0},
		{strings.Repeat("f", 50) + "out?redirect_url=//", strong},
		{"ordinary", 0},
	} {
		u.Reset()
		if !u.read([]byte(tt.in)) {
			t.Fatalf("unexpected rejection of %q", tt.in)
		}
		got := 0
		for i, match := range [...]bool{u.strongMatch, u.rkMatch, u.anyMatch, u.ambigMatch, u.redirPathAuth, u.rootMatch} {
			if match {
				got |= 1 << i
			}
		}
		if got != tt.want {
			t.Errorf("%q: got %06b, want %06b", tt.in, got, tt.want)
		}
	}
}

func TestRedirectTrimAndBounds(t *testing.T) {
	var u uriRedirTrackState
	tabs := strings.Repeat("\t", 16)
	for _, tt := range []struct{ in, want string }{
		{"\v\f\tAbCDef\r\n", "abcdef"},
		{"ABC" + tabs + "\t  Def", "abc" + tabs + "def"},
		{"abc" + tabs + "   def", ""},
		{"abc" + tabs + "\rdef", ""},
		{"abc" + tabs + "\ndef", ""},
		{strings.Repeat("x", 5), ""},
		{strings.Repeat("A", 512) + " \t", strings.Repeat("a", 512)},
		{strings.Repeat("x", 513), ""},
		{"after", ""},
	} {
		u.Reset()
		ok := u.read([]byte(tt.in))
		if ok != (tt.want != "") || ok && string(u.buf[:u.n]) != tt.want {
			t.Fatalf("len=%d: got ok=%t, n=%d, want n=%d", len(tt.in), ok, u.n, len(tt.want))
		}
	}
}
