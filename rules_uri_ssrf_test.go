package secvec

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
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

func TestAuthorityBoundariesAcrossTracks(t *testing.T) {
	e := getRulesEngine()
	w := e.acquireWorkspace()
	defer e.releaseWorkspace(w)
	opts := ragel.StreamOptions{
		CollectMorphology: true, RoleLUT: &syntaxRoleLUT, EnableInlineDecode: true,
		EnableBase64Peek: true, MaxDecodeBytes: 8192, EnableSketch12: true,
	}
	const address = "http://localhost/path"
	// The authority already active at the second separator consumes the
	// terminal backslash. A query boundary parks it before that byte.
	const nested = "http:\\3210177542.catalog.example"
	for _, c := range []struct {
		text        string
		track       ragel.TrackKind
		ssrf, redir int32
	}{
		{"z://" + nested, ragel.TrackRaw, 0, 92},
		{"z://example.invalid?x" + nested, ragel.TrackRaw, 92, 0},
		{"z://[::1]" + nested, ragel.TrackRaw, 96, 92},
		{"https://example.invalid", ragel.TrackRaw, 0, 0},
		{"http%3A%2F%2Flocalhost", ragel.TrackDecoded, 86, 0},
		{"%41" + strings.Repeat("a", 1403) + address, ragel.TrackDecoded, 86, 0},
		{base64.StdEncoding.EncodeToString([]byte(address)), ragel.TrackBase64, 86, 0},
		{"//example.invalid/?x=//localhost", ragel.TrackRaw, 86, 0},
		{"https:\\/example.invalid", ragel.TrackRaw, 0, 0},
		{"https://", ragel.TrackRaw, 0, 0},
	} {
		if _, err := e.prog.ScanStream([]byte(c.text), 0, opts, w.sc); err != nil {
			t.Fatal(err)
		}
		ssrf := w.sc.TrackReg(c.track, e.regs.obfSSRFRisk)
		redir := w.sc.TrackReg(c.track, e.regs.obfRedirRisk)
		if ssrf != c.ssrf || redir != c.redir {
			t.Errorf("track %d input %.72q got %d/%d want %d/%d", c.track, c.text, ssrf, redir, c.ssrf, c.redir)
		}
	}
}

func TestRedirectTrackSymbols(t *testing.T) {
	e := getRulesEngine()
	w := e.acquireWorkspace()
	defer e.releaseWorkspace(w)
	const host = "//ReDirect.example.invalid/path"
	for _, morph := range []bool{true, false} {
		opts := ragel.StreamOptions{
			CollectMorphology: morph, RoleLUT: &syntaxRoleLUT, EnableInlineDecode: true,
			EnableBase64Peek: true, MaxDecodeBytes: 8192,
		}
		for _, tt := range []struct {
			input string
			track ragel.TrackKind
			want  int32
		}{
			{host, ragel.TrackRaw, 92},
			{"goto=\t" + host, ragel.TrackRaw, 92},
			{"//a<b@c>d@redirect.example.invalid/path", ragel.TrackRaw, 92},
			{"//a<b@redirect.example.invalid/path>", ragel.TrackRaw, 0},
			{host + "%27", ragel.TrackRaw, 92},
			{host + "%27", ragel.TrackDecoded, 0},
			{"%2F%2Fredirect.example.invalid%2Fpath", ragel.TrackDecoded, 92},
			{base64.StdEncoding.EncodeToString([]byte(host)), ragel.TrackBase64, 92},
			{base64.StdEncoding.EncodeToString([]byte(host + "'")), ragel.TrackBase64, 0},
		} {
			if _, err := e.prog.ScanStream([]byte(tt.input), 0, opts, w.sc); err != nil {
				t.Fatal(err)
			}
			if got := w.sc.TrackReg(tt.track, e.regs.bareOpenRedirScore); got != tt.want {
				t.Errorf("morph=%t track=%d input=%q got %d want %d", morph, tt.track, tt.input, got, tt.want)
			}
		}
	}
}
