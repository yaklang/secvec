package secvec

import (
	"strings"
	"testing"
)

func TestEnvironmentWordAssembly(t *testing.T) {
	model, err := DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	const first = "${TERM:12:1}"
	const second = "${LANG:34:1}"
	for _, raw := range []string{first + second, second + first + " -l", first + second + "${IFS}-ab"} {
		r, err := model.DetectPayload([]byte(raw))
		v := EmbedPayload2xString(raw)
		if err != nil || !r.Alert || r.Family != ClassCMDi || !r.Evidence.Localized || r.Evidence.ByteEnd != len(raw) ||
			r.Evidence.DominantChain != "environment_word_assembly" || v[Dim2xSubCMDiUnix] < .8 {
			t.Errorf("assembly %q feature %.2f alert %t family %s evidence %+v err %v", raw, v[Dim2xSubCMDiUnix], r.Alert, r.Family, r.Evidence, err)
		}
	}
	for _, v := range []string{first, first + " " + second, first + "/", "backup-" + first + second,
		first + second + ".txt", first + second + " -", first + second + " flag", "${date:0:1}${date:1:1}",
		"${TERM:12:0}" + second, "${TERM:12:2}" + second, "${TERM::1}" + second,
		"${TERM:1:1" + second, first + "${IFS}" + second, first + "${LANG:34:1",
		strings.Repeat(first, 25), strings.ToLower(first + second),
	} {
		if sliceProgram([]byte(v)) {
			t.Errorf("unexpected assembly %q", v)
		}
	}
}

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
