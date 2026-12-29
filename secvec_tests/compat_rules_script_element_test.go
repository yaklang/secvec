package secvec_tests

import (
	"strings"
	"testing"

	"github.com/yaklang/secvec"
)

func TestScriptElementSuffix(t *testing.T) {
	model, err := secvec.DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	engine, err := secvec.NewDefaultEngine()
	if err != nil {
		t.Fatal(err)
	}
	var batch [][]byte
	for _, prefix := range []string{
		"<script>notify(2)</script>", "<ScRiPt>x</SCRIPT>", "<script src=//example.invalid>",
		"<svg><script>notify(2)</script></svg>", "<script>alert(1)</script>",
	} {
		for _, count := range []int{0, 1, 21, 22, 23, 24, 48, 300, 1500} {
			b := []byte(prefix + strings.Repeat("A", count))
			batch = append(batch, b)
			v := secvec.EmbedPayload2x(b)
			if v.ToPVec() != secvec.EmbedPayload(b) {
				t.Errorf("%q + %d: scalar prefix mismatch", prefix, count)
			}
			p := engine.PayloadChain.RunVec2x(v).Final
			if !p.IsAttack || p.Label != secvec.ClassXSS || p.AlertCredibility() < .80 {
				t.Errorf("%q + %d: label %s credibility %.3f", prefix, count, p.Label, p.AlertCredibility())
			}
			d, err := model.DetectPayload(b)
			if err != nil || !d.Alert || d.Family != secvec.ClassXSS || d.ScannedBytes != len(b) ||
				!d.Evidence.Localized || d.Evidence.ByteStart != 0 || d.Evidence.ByteEnd != len(prefix) ||
				d.Evidence.DominantChain != "script_element" || d.Evidence.Decoded {
				t.Errorf("%q + %d: %s evidence %+v err=%v", prefix, count, d.Family, d.Evidence, err)
			}
		}
	}
	for i, v := range secvec.EmbedPayload2xBatch(batch, nil) {
		if v != secvec.EmbedPayload2x(batch[i]) {
			t.Errorf("batch %d mismatch", i)
		}
	}
}

func TestScriptElementExclusions(t *testing.T) {
	m, err := secvec.DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	for _, text := range []string{
		"about <script>name</script>", "<script src=''>", "<scripture>name</scripture>",
		"<script>name", "<script>name</script>\nmore", "<script>name</script><b>extra</b>",
		"<script type='application/json'>{}</script>", "<script>export let count;</script>",
		"<script>some example text</script>", "&lt;script&gt;name&lt;/script&gt;",
		"\x60\x60\x60html\n<script>name</script>\n\x60\x60\x60", "<svg><script>x</script>",
	} {
		d, err := m.DetectPayload([]byte(text))
		if err != nil || d.Evidence.DominantChain == "script_element" {
			t.Errorf("%q got %+v err=%v", text, d.Evidence, err)
		}
	}
}
