package secvec

import "testing"

func TestLaunchPairedOperations(t *testing.T) {
	for _, s := range []string{"pwd | {{12*49}}", "hostname|@(19*43)"} {
		if !linkedCommand([]byte(s)) {
			t.Errorf("missing pipeline %q", s)
		}
	}
	for _, s := range []string{
		"pwd | {{label}}", "pwd | {{12*}}", "name|{{12*49}}", "title | id",
		"pwd | 12*49", "preceding text pwd|{{12*49}}", "hostname||@(19*43)",
	} {
		if linkedCommand([]byte(s)) {
			t.Errorf("borrowed pipeline operand %q", s)
		}
	}
	for _, s := range []string{"$((5+27)); pwd", "$((13 * 21)) | hostname"} {
		if !interruptedOperation([]byte(s)) {
			t.Errorf("missing statement %q", s)
		}
	}
	for _, s := range []string{
		"$((5+27))", "$((5+27)) pwd", "$((x*y)); pwd", "$((5+)); pwd", "$((5+27); pwd",
		"$((5+27)); hours", "5*21; pwd", "$((5*21)) | notes",
	} {
		if interruptedOperation([]byte(s)) {
			t.Errorf("unexpected operation %q", s)
		}
	}
}

func TestLaunchClientOptions(t *testing.T) {
	for _, s := range []string{"-o ProxyCommand='pwd' build", "-oProxyCommand=pwd worker@192.0.2.20"} {
		if !proxyOption([]byte(s), true) {
			t.Errorf("lost target %q", s)
		}
	}
	if !executionOption([]byte("-oProxyCommand=hostname")) {
		t.Fatal("standalone typed option")
	}
	for _, s := range []string{
		"-o ProxyCommand=pwd", "-o ProxyCommand='pwd' user@", "-o ProxyCommand=pwd @server",
		"-o ProxyCommand='pwd' server user", "-O ProxyCommand=pwd server", "-o ProxyJump=pwd server",
		"-o ProxyCommand='info' server", "-o ProxyCommand='pwd server", "-oProxyCommand= server",
	} {
		if proxyOption([]byte(s), true) {
			t.Errorf("incomplete client invocation %q", s)
		}
	}
}
