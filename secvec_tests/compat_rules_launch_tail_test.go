package secvec_tests

import (
	"testing"
)

func TestBoundedNativeNames(t *testing.T) {
	launch := committedLaunch(t, actionInputs(t))
	for _, suffix := range []string{"share", "view"} {
		if launch([]byte("net " + suffix)) {
			t.Errorf("accepted standalone name %s", suffix)
		}
		if !launch([]byte("cmd /c net " + suffix)) {
			t.Errorf("lost qualified invocation %s", suffix)
		}
	}
}
