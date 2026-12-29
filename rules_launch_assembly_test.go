package secvec

import (
	"strings"
	"testing"
)

func TestNativeWordAssembly(t *testing.T) {
	for _, tc := range []struct {
		text string
		want bool
	}{
		{"G\x60e\x60t-Location", true}, {"G\x60e\x60t-Service", true},
		{"i^pconfig", true}, {"i^pconfig /all", true}, {"ipconfig /^all", false},
		{"ipconfig", false}, {"Get-Location", false}, {"Get-Items", false},
		{"i^pconfig /unknown", false}, {"i^pconfig|other", false},
		{"\x60ipconfig\x60", false}, {"i^p\x60config", false}, {"i^pconfig\n", false},
		{"a^b", false}, {"a^2+b^2", false}, {"i^pconfig^", false}, {"i^^pconfig", false},
		{"read i^pconfig", false}, {"i^pconfig &", false}, {"'i^pconfig'", false},
		{"i^pconfig" + strings.Repeat(" /all", 14), false},
	} {
		if got := escapedNativeProgram([]byte(tc.text)); got != tc.want {
			t.Errorf("%q escaped native word %t", tc.text, got)
		}
	}
}
