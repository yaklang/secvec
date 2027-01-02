package secvec_tests

import (
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
)

func TestResponseAttributeRecovery(t *testing.T) {
	for _, tc := range []struct {
		middle string
		count  int
	}{
		{" ", 1}, {"\r", 2}, {" \t\r", 2},
	} {
		message := []byte("HTTP/1.1 200 OK\r\nSet-Cookie: a=1;" + tc.middle + "; Secure\r\n\r\n")
		var h plans.Head
		var start plans.StartLine
		var key ragel.PropertyLine
		var ctl plans.Control
		_, rest := h.SplitStart(plans.ResponseHead(), message, &start)
		_, rest, _ = h.SplitHeader(rest, nil, false, &key, &ctl)
		if string(rest) != "\r\n" || ctl.Parameters.Attributes != tc.count || ctl.Parameters.Malformed != 1 {
			t.Fatalf("interior %q: attributes %+v", tc.middle, ctl.Parameters)
		}
	}
}
