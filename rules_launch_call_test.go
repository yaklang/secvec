package secvec

import (
	"testing"
)

func TestLaunchArgumentOwnership(t *testing.T) {
	for input, want := range map[string]bool{
		`spawn("sh", ["-c","pwd"])`:          true,
		`spawn("sh", ["-v","pwd"])`:          false,
		`spawn("sh", ["-c","pwd","extra"])`:  false,
		`spawn("sh", ["-c"],"pwd")`:          false,
		`jobs.spawn("sh", ["-c","pwd"])`:     false,
		`subprocess.check_call(["pwd"])`:     true,
		`subprocess.run("pwd",shell=True)`:   true,
		`subprocess.run("pwd",shell=False)`:  false,
		`subprocess.run("note",shell=True)`:  false,
		`subprocess.run(["ignored", "pwd"])`: false,
		`log(os.execute('pwd'))`:             false,
		`os.execute('pwd');`:                 true,
	} {
		p := proveScalar([]byte(input))
		if (p.family == ClassCMDi) != want {
			t.Errorf("invocation %q gave %+v", input, p)
		}
	}
}
