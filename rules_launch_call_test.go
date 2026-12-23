package secvec

import "testing"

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
func TestLaunchActionArguments(t *testing.T) {
	for input, want := range map[string]bool{
		"ps aux": true, "ps aux more": false, "ls -la ~": true, "ls -la item": false,
		"cat .env": true, "cat .env.txt": false, "cat README": false,
		"cmd /c sc query": true, "sc query": false, "cmd /c sc query draft report": false,
		"pwsh -c Get-ChildItem Env:": true, "pwsh -c 'Get-ChildItem Env:'": true,
		"pwsh -c 'Get-ChildItem Env: x'": false, "pwsh -c Get-ChildItem data": false,
		"find . -exec pwd \\;": true, "find . -exec pwd ;": true, "find . -exec pwd ; next": false,
	} {
		if got := completeLaunchBytes([]byte(input)); got != want {
			t.Errorf("command %q gave %v", input, got)
		}
	}
}
