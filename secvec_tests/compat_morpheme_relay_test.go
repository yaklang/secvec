//go:build secvec_accuracy_wip

package secvec_tests

import (
	"strings"
	"testing"

	"github.com/yaklang/minirehs/morpheme"
	"github.com/yaklang/secvec"
)

// Inert message data. A complete channel is a context clue, never
// evidence that an operation was actually performed.
const relayNote = "ipcRenderer.send('run', {command:'blue sky'})"

func TestMorphemeRelayEvidence(t *testing.T) {
	model, err := secvec.DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	o := morpheme.NewWorkspace()
	parse := func(s string) secvec.IslandAssessment {
		return assessEvidence(t, secvec.IslandRelay, reduceEvidenceField(o, []byte(s), morpheme.ModePayload, morpheme.FieldRequest{Layout: true}))
	}
	for _, value := range []string{relayNote, "ipcRenderer.invoke(\"command\", {script: 'green lake'})"} {
		s := " " + value + "; "
		a := parse(s)
		if !a.Recovered || !a.Structural || !a.Contextual || a.Score != 0 || a.Family != secvec.ClassXSS || a.RawStart != 1 || int(a.RawEnd) != len(value)+1 {
			t.Errorf("wrong relation or location %+v", a)
		}
		r, err := model.DetectPayload([]byte(s))
		if err != nil || !r.Alert || r.Source != secvec.PayloadFromStructure || r.Family != secvec.ClassXSS || !r.ContextRequired || r.Review || r.Incomplete || r.Evidence.ByteStart != 1 || r.Evidence.ByteEnd != len(value)+1 {
			t.Errorf("payload %q alert=%t source=%s family=%s context=%v err=%v", s, r.Alert, r.Source, r.Family, r.ContextRequired, err)
		}
	}
	for _, tc := range [][2]string{
		{"ipcRenderer", "ui"}, {"Renderer", "renderer"}, {"send", "log"}, {"run", "title"}, {"run", "Run"}, {"command:", "title:"}, {"command:", "flag:command,command:"},
		{"blue sky", "blue"}, {"blue sky", " "}, {"blue sky", "blue "}, {"blue sky", "\n\n"}, {"blue sky", "white\nlight"},
		{"'blue sky'", "caption"}, {"'blue sky'", "{name:'blue sky'}"},
	} {
		if parse(strings.Replace(relayNote, tc[0], tc[1], 1)).Recovered {
			t.Errorf("unexpected match after %q", tc)
		}
	}
	for _, s := range []string{"ui." + relayNote, "Example " + relayNote, relayNote + " more", "a(); " + relayNote, "~~~\n" + relayNote + "\n~~~", "contextBridge.exposeInMainWorld('palette', {run: v => ui.show('run',v)})", "contextBridge.exposeInMainWorld('palette',{run: v => ipcRenderer.send('run','v')})", "contextBridge.exposeInMainWorld('palette',{run: v => ipcRenderer.send('run',filter(v))})"} {
		if parse(s).Recovered {
			t.Errorf("unexpected relay for %q", s)
		}
	}
}
