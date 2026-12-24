package secvec

import (
	"github.com/yaklang/secvec/morpheme"
	"testing"
)

const countedAction = `O:8:"stdClass":1:{s:7:"command";s:8:"hostname";}`
const countedDisplay = `O:8:"stdClass":1:{s:7:"caption";s:8:"hostname";}`
const countedOption = `O:8:"stdClass":1:{s:7:"command";s:7:"preview";}`

func TestMorphemeCountedScope(t *testing.T) {
	var observer islandObserver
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
		if d := countedDecision(observer.read([]byte(v), morpheme.ModePayload), len(v)); d.recover {
			t.Errorf("unexpected binding %q", v)
		}
	}
	pm, err := DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{countedAction, `a:1:{s:7:"command";s:8:"hostname";}`, `a:1:{s:5:"prefs";` + countedAction + "}"} {
		r, err := pm.DetectPayloadResult([]byte(v), PayloadResultOptions{})
		if err != nil || !r.Alert || r.Review || !r.Coverage.Complete || r.Family != ClassDeserialization ||
			!r.Evidence.Localized || r.Evidence.Start != 0 || r.Evidence.End != len(v) || r.Uncertainty&RequiresFieldContext == 0 {
			t.Errorf("missing contextual record %+v %v", r, err)
		}
	}
	for _, v := range []string{countedDisplay, countedOption} {
		r, err := pm.DetectPayloadResult([]byte(v), PayloadResultOptions{})
		if err != nil || r.Alert || r.Review || !r.Coverage.Complete {
			t.Errorf("passive carrier %+v %v", r, err)
		}
	}
}
