package secvec

import (
	"strings"
	"testing"
)

func TestInterruptedOperationRoles(t *testing.T) {
	for _, op := range []string{"whoami", "pwd", "uname -s"} {
		for _, sep := range []string{";", "|", "&&", "||", "\n", "\r\n"} {
			for _, prefix := range []string{"37", "192.0.2.7", ""} {
				for _, gap := range []string{"", " ", "\t"} {
					input := prefix + sep + gap + op
					if !interruptedOperation([]byte(input)) {
						t.Errorf("lost complete operation %q", input)
					}
					if interruptedOperation([]byte(input + " note")) {
						t.Errorf("absorbed free operand %q", input)
					}
				}
			}
		}
	}
	for _, value := range []string{
		"id", "whoami", "table|id", "item;id", "section;head;table",
		"count & id", "name|hostname|field", "37 | height", "37 | identity",
		"note about 37; whoami", "v=37;whoami", "example.invalid/?page=37&whoami",
		"37/12; pwd", "999.0.2.7; pwd", "37; pwd # documentation", "37; pwd\x00",
		"37; title", "'37;whoami'", "37&&", "37|", "37| |pwd", "37|pwd|name",
		"console.log('pwd')", "$(label)", "before $(pwd)", "after; a $(pwd)",
		"37|Sleep 1", "54 | sleep #", "3; sleep 0.5", "37; sleep 1 extra",
		strings.Repeat("a", 192) + "; whoami",
	} {
		if interruptedOperation([]byte(value)) {
			t.Errorf("accepted ambiguous field %q", value)
		}
	}
}

func TestBoundedNativeNames(t *testing.T) {
	for _, suffix := range []string{"share", "view"} {
		if completeLaunchBytes([]byte("net " + suffix)) {
			t.Errorf("accepted standalone name %s", suffix)
		}
		if !completeLaunchBytes([]byte("cmd /c net " + suffix)) {
			t.Errorf("lost qualified invocation %s", suffix)
		}
	}
}
