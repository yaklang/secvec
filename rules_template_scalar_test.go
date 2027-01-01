package secvec

import (
	"testing"
)

func TestTemplateCallReceiver(t *testing.T) {
	for _, tt := range []struct {
		expr string
		want bool
	}{
		{"Runtime.getRuntime().exec()", true},
		{"T(java.lang.Runtime).getRuntime().exec()", true},
		{"T(java.lang.Display).getRuntime().exec()", false},
		{"Runtime.show().exec()", false},
		{"os.system()", true},
		{"ui.system()", false},
		{"require('child_process').exec()", true},
		{"require('child_process').buffer.exec()", false},
		{"require('child_process', mode).exec()", false},
	} {
		p := browserCode{b: []byte(tt.expr)}
		if !p.lex() || p.templateLauncher(p.n-3) != tt.want || p.templateCall() {
			t.Errorf("receiver or empty arguments: %q", tt.expr)
		}
	}
}
