//go:build secvec_accuracy_wip

package secvec_tests

import (
	"github.com/yaklang/secvec"
	"testing"
)

func TestMorphemeMemberPayloadResult(t *testing.T) {
	pm, err := secvec.DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	const v = "ｃｏｎｓｔｒｕｃｔｏｒ．ｐｒｏｔｏｔｙｐｅ．ｔｉｔｌｅ＝３"
	r, err := pm.DetectPayloadResult([]byte(v), secvec.PayloadResultOptions{})
	if err != nil || !r.Alert || r.Review || !r.Coverage.Complete || r.Family != secvec.ClassProtoPollution || r.Uncertainty&secvec.RequiresFieldContext == 0 ||
		!r.Evidence.Localized || !r.Evidence.Decoded || r.Evidence.Start != 0 || r.Evidence.End != len(v) {
		t.Fatalf("lost contextual assignment: %+v %v", r, err)
	}
}
