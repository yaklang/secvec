package secvec_tests

import (
	"testing"

	"github.com/yaklang/minirehs/morpheme"
	"github.com/yaklang/secvec"
)

const countedAction = `O:8:"stdClass":1:{s:7:"command";s:8:"hostname";}`

const countedDisplay = `O:8:"stdClass":1:{s:7:"caption";s:8:"hostname";}`

const countedOption = `O:8:"stdClass":1:{s:7:"command";s:7:"preview";}`

func TestMorphemeCountedScope(t *testing.T) {
	observer := morpheme.NewWorkspace()
	for _, v := range []string{countedDisplay, countedOption,
		`a:1:{s:4:"note";s:8:"hostname";}`,
		`a:2:{s:7:"command";s:7:"preview";s:4:"name";s:8:"hostname";}`,
		`a:1:{s:4:"name";a:1:{s:7:"command";s:7:"preview";}}`,
		`O:7:"stdClass":1:{s:7:"command";s:8:"hostname";}`,
		`a:1:{t:7:"command";s:8:"hostname";}`,
		`a:2:{s:7:"command";s:8:"hostname";t:1:"b";s:1:"c";}`,
		`a:1:{s:7:"command";s:8:"hostname";}.`,
		`a:1:{s:7:"command";s:8:"hostname";} `,
	} {
		if d := assessEvidence(t, secvec.IslandCounted, reduceEvidenceField(observer, []byte(v), morpheme.ModePayload, morpheme.FieldRequest{})); d.Recovered {
			t.Errorf("unexpected binding %q", v)
		}
	}
	pm, err := secvec.DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{countedAction, `a:1:{s:7:"command";s:8:"hostname";}`, `a:1:{s:5:"prefs";` + countedAction + "}"} {
		r, err := pm.DetectPayloadResult([]byte(v), secvec.PayloadResultOptions{})
		if err != nil || !r.Alert || r.Review || !r.Coverage.Complete || r.Family != secvec.ClassDeserialization ||
			!r.Evidence.Localized || r.Evidence.Start != 0 || r.Evidence.End != len(v) || r.Uncertainty&secvec.RequiresFieldContext == 0 {
			t.Errorf("missing contextual record %+v %v", r, err)
		}
	}
	for _, v := range []string{countedDisplay, countedOption} {
		r, err := pm.DetectPayloadResult([]byte(v), secvec.PayloadResultOptions{})
		if err != nil || r.Alert || r.Review || !r.Coverage.Complete {
			t.Errorf("passive carrier %+v %v", r, err)
		}
	}
}
