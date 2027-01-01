package secvec_tests

import (
	"testing"

	"github.com/yaklang/secvec"
)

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
