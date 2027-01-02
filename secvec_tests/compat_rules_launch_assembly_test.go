//go:build secvec_accuracy_wip

package secvec_tests

import (
	"strings"
	"testing"

	"github.com/yaklang/secvec"
	"github.com/yaklang/secvec/vecplan"
)

func TestEnvironmentWordAssembly(t *testing.T) {
	model, err := secvec.DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	const first = "${TERM:12:1}"
	const second = "${LANG:34:1}"
	for _, raw := range []string{first + second, second + first + " -l", first + second + "${IFS}-ab"} {
		r, err := model.DetectPayload([]byte(raw))
		v := secvec.EmbedPayload2xString(raw)
		if err != nil || !r.Alert || r.Family != secvec.ClassCMDi || !r.Evidence.Localized || r.Evidence.ByteEnd != len(raw) ||
			r.Evidence.DominantChain != "environment_word_assembly" || v[secvec.Dim2xSubCMDiUnix] < .8 {
			t.Errorf("assembly %q feature %.2f alert %t family %s evidence %+v err %v", raw, v[secvec.Dim2xSubCMDiUnix], r.Alert, r.Family, r.Evidence, err)
		}
	}
	for _, v := range []string{first, first + " " + second, first + "/", "backup-" + first + second,
		first + second + ".txt", first + second + " -", first + second + " flag", "${date:0:1}${date:1:1}",
		"${TERM:12:0}" + second, "${TERM:12:2}" + second, "${TERM::1}" + second,
		"${TERM:1:1" + second, first + "${IFS}" + second, first + "${LANG:34:1",
		strings.Repeat(first, 25), strings.ToLower(first + second),
	} {
		if vecplan.TokenAssembly().EvalSliceBytes([]byte(v)) {
			t.Errorf("unexpected assembly %q", v)
		}
	}
}
