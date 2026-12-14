package secvec

import (
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func TestPrivateDirectoryEvidence(t *testing.T) {
	b := ragel.NewBuilder()
	var f payloadFlagIDs
	registerPrivatePath(b, &f)
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	for _, prog := range []*ragel.Program{p, p.PureGoView()} {
		sc, err := prog.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		defer sc.Close()
		for _, tc := range []struct {
			text string
			want bool
		}{
			{"0x2fEtC0X2Fissue", true},
			{"0x5cetc0x5cHOSTS?", true},
			{"%uE124etc%ue124issue", true},
			{"%c0%afetc%C0%AFissue", true},
			{"\xf8\x80\x80\x80\xafetc\xf8\x80\x80\x80\xafissue", true},
			{"..\x01/etc/issue", true},
			{"read /etc/issue for details", false},
			{"../../docs/hosts", false},
			{"../etc/issue", false},
			{"xx../..//etc/issue", false},
			{"0x2fetc0x2fissues", false},
			{"0x2fetc0x2fissue.txt", false},
			{"0x2fetc0x5cissue", false},
			{"0x3-etc0x3-issue", false},
			{"%u0041etc%u0041issue", false},
			{"%uE00xetc%uE00xissue", false},
			{"%c0%afetc%c1%afissue", false},
			{"%c3%afetc%c3%afissue", false},
			{"\xc3\xafetc\xc3\xafissue", false},
			{"\xc0\xafetc\xc1\xafissue", false},
			{"not an issue", false},
		} {
			if _, err := prog.ScanStream([]byte(tc.text), 0, ragel.StreamOptions{}, sc); err != nil {
				t.Fatal(err)
			}
			if sc.TrackHasFlag(ragel.TrackRaw, f.maskedSystemPath) != tc.want {
				t.Errorf("C99=%t %q want=%t", prog.HasC99Kernel(), tc.text, tc.want)
			}
		}
	}
}
