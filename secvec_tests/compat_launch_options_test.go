package secvec_tests

import (
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fielddecision"
)

func TestLaunchOptionRoles(t *testing.T) {
	for _, reader := range actionInputs(t) {
		check := func(s string, want int32) {
			t.Helper()
			var got int32
			reader.read(t, []byte(s), func(a ragel.FlowActions) { got = namedRegister(t, a, ragel.TrackRaw, "scalar_launch") })
			if got != want {
				t.Errorf("got %d want %d on %q", got, want, s)
			}
		}
		for _, s := range []string{
			"sh --login -c 'pwd'", "bash --noprofile --norc -c pwd", "bash -o pipefail -c pwd",
			"/bin/sh -euc 'ls -la /reports'", "timeout -s TERM 7 sh -c pwd", "busybox pwd",
		} {
			check(s, fielddecision.CommandArgument)
			check(strings.ReplaceAll(s, " ", "\t"), fielddecision.CommandArgument)
			check(s+" extra", 0)
		}
		for _, prefix := range []string{"python", "python3", "python3.9", "pypy3", "/usr/bin/python3.11.1"} {
			check(prefix+" -B -c 'subprocess.run(preview)'", fielddecision.ExpressionArgument)
			check(prefix+" -B -c 'print(preview)'", 0)
			check(prefix+" -c 'test.subprocess.run(preview)'", 0)
		}
		for _, s := range []string{
			"sh --help -c pwd", "sh -c -i pwd", "sh -o unknown -c pwd", "sh -xcx pwd", "sh -c 'pwd extra'",
			"python3. -c 'subprocess.run(preview)'", "python3.11a -c 'subprocess.run(preview)'",
			"python3..9 -c 'subprocess.run(preview)'", "python3 -c 'test.exec(example)'",
			"python3 -O 'subprocess.run(preview)'", "env -i -i pwd", "timeout 3s pwd",
			"bash -o -c pwd", "bash -c 'ls --help'", "bash -c 'ls -la /reports readme'", "command --help",
		} {
			check(s, 0)
		}
	}
}
