package fieldplan

import "testing"

func TestSharedProgramScope(t *testing.T) {
	p := OperandPhrases()
	for i, tc := range []struct {
		line     string
		complete bool
	}{
		{"env -i hostname", true}, {"env -i -i hostname", false},
		{"env hostname /notes", false}, {"env -I{} hostname", false},
		{"xargs -I{} hostname", true}, {"xargs -I{} -I{} hostname", false},
		{"chroot '/paper' hostname", true}, {"chroot 'paper' hostname", false},
		{"timeout -s TIME 035 hostname", true}, {"timeout 123456 hostname", false},
		{"timeout 20 timeout 3 hostname", false}, {"timeout 20 /bin/hostname", true},
		{"env env", true}, {"env env hostname", false}, {"command hostname", true},
		{"exec /usr/bin/ls -a", false}, {"exec ls -a", true},
	} {
		b := []byte(tc.line)
		for j := 0; j <= len(b); j++ {
			r := p.Start()
			r.Feed(b[:j], false)
			got := r.Feed(b[j:], true)
			if got.Status != 0 || (got.Output&PhraseComplete != 0) != tc.complete {
				t.Fatalf("case %d split %d gives %+v", i, j, got)
			}
		}
	}
}
