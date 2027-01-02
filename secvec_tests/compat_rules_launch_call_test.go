package secvec_tests

import (
	"testing"
)

func TestLaunchActionArguments(t *testing.T) {
	launch := committedLaunch(t, actionInputs(t))
	for input, want := range map[string]bool{
		"ps aux": true, "ps aux more": false, "ls -la ~": true, "ls -la item": false,
		"cat .env": true, "cat .env.txt": false, "cat README": false,
		"cmd /c sc query": true, "sc query": false, "cmd /c sc query draft report": false,
		"pwsh -c Get-ChildItem Env:": true, "pwsh -c 'Get-ChildItem Env:'": true,
		"pwsh -c 'Get-ChildItem Env: x'": false, "pwsh -c Get-ChildItem data": false,
		"find . -exec pwd \\;": true, "find . -exec pwd ;": true, "find . -exec pwd ; next": false,
	} {
		if got := launch([]byte(input)); got != want {
			t.Errorf("command %q gave %v", input, got)
		}
	}
}
