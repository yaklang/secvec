package secvec

import "testing"

func TestOptionOwnership(t *testing.T) {
	for _, r := range []struct {
		s    string
		want bool
	}{
		{"find . -exec pwd +", true},
		{"find . -exec pwd", false},
		{"find . -- -exec pwd +", false},
		{"tar --to-command=pwd -xf test.tar", true},
		{"tar -- --to-command=pwd", false},
		{"tar --file=--to-command=pwd", false},
		{"tar --to-command=unknown", false},
		{"git status -- --upload-pack=pwd", false},
		{"git status --format=pwd", false},
		{"awk 'BEGIN { print(label) }'", false},
		{"sed -n '3p' file.txt", false},
		{"source /tmp/preview", true},
		{"source /home/user/profile", false},
		{"cat <(pwd)", true},
		{"cat <(echo preview)", true},
		{"cat <(echo preview) extra", false},
		{"cat <(pwd", false},
		{"cat 'echo preview'", false},
		{"echo preview", false},
		{"sh <<< 'pwd'", true},
		{"sh <<< 'preview text'", false},
		{"sh <<< 'pwd' tail", false},
		{"PATH=/tmp/tools:$PATH pwd", true},
		{"path=/tmp/tools:$PATH pwd", false},
		{"PATH=/opt/tools:$PATH pwd", false},
		{"PATH=/tmp/tools:$PATH", false},
		{"PYTHONPATH=/tmp/assets viewer preview.py", false},
		{"PYTHONPATH=/tmp/assets python3 preview.txt", false},
	} {
		if got := completeLaunchBytes([]byte(r.s)); got != r.want {
			t.Errorf("%q got %v", r.s, got)
		}
	}
}
