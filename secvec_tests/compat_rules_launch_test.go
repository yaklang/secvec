package secvec_tests

import (
	"net/url"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func TestLaunchTrackBoundaries(t *testing.T) {
	// Values stored by the scalar_launch register.
	const launchPipeline, launchCommand, launchProcess int32 = 1, 2, 3
	const urlText = "https://example.invalid/fixture"
	for _, inputCase := range actionInputs(t) {
		check := func(b string, want int32) {
			t.Helper()
			for _, tr := range []ragel.TrackKind{ragel.TrackRaw, ragel.TrackDecoded} {
				v := b
				if tr == ragel.TrackDecoded {
					v = strings.ReplaceAll(url.QueryEscape(b), "+", "%20")
				}
				inputCase.read(t, []byte(v), func(a ragel.FlowActions) {
					if got := namedRegister(t, a, tr, "scalar_launch"); got != want {
						t.Errorf("track %v on %q got %d want %d", tr, b, got, want)
					}
				})
			}
		}
		for _, gap := range []string{" ", "  ", "\t", " \t "} {
			check("sh"+gap+"-c"+gap+"'pwd'", launchCommand)
			check("curl"+gap+urlText+gap+"|"+gap+"sh", launchPipeline)
			check("curl"+gap+urlText+gap+"|"+gap+"wc", 0)
		}
		// A removed comment may corroborate a decoded launch, never a raw one.
		inputCase.read(t, []byte("sh%20%2F%2Anote%2A%2F%20-c%20pwd"), func(a ragel.FlowActions) {
			if namedRegister(t, a, ragel.TrackRaw, "scalar_launch") != 0 || namedRegister(t, a, ragel.TrackDecoded, "scalar_launch") != launchCommand {
				t.Error("comment provenance lost")
			}
		})
		check("cmd.exe /C dir", launchCommand)
		for _, wrapper := range []string{"command", "busybox", "exec"} {
			for _, gap := range []string{"; ", " | ", " & "} {
				check(wrapper+gap+"pwd", 0)
			}
			check(wrapper+" pwd", launchCommand)
		}
		check("PATH=/tmp/tools:$PATH pwd", launchCommand)
		check("path=/tmp/tools:$PATH pwd", 0)
		check("PyThOnPaTh=/tmp/sample python3 report.py", 0)
		check("PYTHONPATH=/tmp/sample python3 report.py", launchCommand)
		check("cat <(pwd)", launchCommand)
		check("python3 -c 'subprocess.run(preview)'", launchProcess)
		check("python3 -c 'print(\"subprocess.run(preview)\")'", 0)
		check("python3 -c 'other.run(preview)'", 0)
		check("python3 -c 'subprocess.run()'", 0)
		for _, s := range []string{"curl " + urlText, "curl " + urlText + " || sh", "curl " + urlText + " |", "curl " + urlText + " | sh notes",
			"man sh -c pwd", "sh -c", "sh -c 'pwd", "sh -c 'pwd' extra", "sh -c\npwd", "sh -c 'pwd'\x00",
			"sh -c # pwd", "sh -c 'pwd' # note", "busybox ", "timeout 1", "sh " + strings.Repeat(" ", 510) + "-c pwd"} {
			check(s, 0)
		}
	}
}

func TestShellOperandIsolation(t *testing.T) {
	launch := committedLaunch(t, actionInputs(t))
	for _, r := range []struct {
		s    string
		want bool
	}{
		{"sh -c ls -l /preview", true},
		{"sh -c 'ls -l /preview'", true},
		{"sh -c 'ls' -l /preview", false},
		{"sh -c ls -l /preview notes", false},
		{"sh -c ls --invalid", false},
		{"ls /preview", false},
		{"chroot / pwd", true},
		{"chroot relative pwd", false},
		{"eval 'pwd'", true},
		{"eval 'pwd' other", false},
		{"xargs -I{} pwd", true},
		{"xargs -I{} preview", false},
		{`Rscript -e 'system(label)'`, true},
		{`Rscript -e 'print("system(label)")'`, false},
		{`lua -e os.execute(label)`, true},
		{`lua -e 'os.execute(label)'junk`, false},
		{`lua -e 'other.os.execute(label)'`, false},
		{`node -e 'process.mainModule.require("child_process").spawn(label)'`, true},
		{`node -e 'other.require("child_process").spawn(label)'`, false},
		{`perl -e 'open(f,"preview.txt")'`, false},
		{`perl -e 'open(f,"|preview")'`, true},
		{`perl -e 'open(f,"preview")'`, false},
		{`perl -e 'qx(label)'`, true},
	} {
		if got := launch([]byte(r.s)); got != r.want {
			t.Errorf("%q got %v", r.s, got)
		}
	}
}
