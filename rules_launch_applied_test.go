package secvec

import (
	"strings"
	"testing"
)

func TestAppliedLauncherBoundaries(t *testing.T) {
	for _, op := range []string{
		"cmd /K dir", "env -i sh -c pwd", "nice -n 3 sh -c pwd", "stdbuf -oL sh -c pwd",
		"flock /var/lock/job sh -c pwd", "script -c pwd /dev/null", "nohup sh -c pwd &",
		"ssh -o ProxyCommand='sh -c pwd' worker", "mkdir /var/tmp/export", "mv /tmp/first /tmp/second",
		"dd if=/var/tmp/input of=/tmp/output bs=4K count=1", "uname -s",
	} {
		for _, prefix := range []string{"report-2.pdf;", "16;", "account;"} {
			if !interruptedOperation([]byte(prefix + " " + op)) {
				t.Errorf("lost %s after %s", op, prefix)
			}
		}
	}
	for _, input := range []string{
		"report; id", "key|id", "report | ls -l /data", "file; mkdir", "note; mkdir directory",
		"filename; mv /tmp/a", "file; dd status=progress", "file; dd if=/tmp/log of=summary",
		"item; ssh -o Description='sh -c pwd' worker", "report; nice -n high sh -c pwd",
		"service; script -c 'pwd' help", "label; echo aliases", "a; cmd /c directory", "a; nice -n 3",
		"my report; sh -c pwd", "a; sh -c pwd\nmore", "a; ssh -o ProxyCommand='pwd worker",
	} {
		if interruptedOperation([]byte(input)) {
			t.Errorf("unexpected operation %q", input)
		}
	}
}

func TestExecutionOptions(t *testing.T) {
	for _, text := range []string{
		"-TT 'sh -c pwd' backup.zip", "--unzip-command pwd report.zip", "--checkpoint=3 --checkpoint-action=exec=pwd",
		"-c core.sshCommand='sh -c pwd' fetch ssh://mirror.invalid/team",
	} {
		for _, gap := range []string{" ", "\t"} {
			if !executionOption([]byte(strings.Replace(text, " ", gap, 1))) {
				t.Errorf("missing option %q", text)
			}
		}
	}
	for _, text := range []string{
		"-TT 'sh -c pwd' notes", "-TT 'pwd backup.zip", "-TT title backup.zip", "-- --checkpoint-action=exec=pwd",
		"--checkpoint=foo --checkpoint-action=exec=pwd", "--checkpoint-action=echo=pwd",
		"-c core.name=pwd clone ssh://mirror.invalid/team", "-c core.sshCommand=pwd status",
	} {
		if executionOption([]byte(text)) {
			t.Errorf("invalid option context %q", text)
		}
	}
	if !remoteFile([]byte("https://mirror/preview.hta"), ".hta") || remoteFile([]byte("https://mirror/preview.hta")) {
		t.Fatal("only a typed file can use an unqualified host")
	}
}
