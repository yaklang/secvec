//go:build minirehs_regions

package secvec

import (
	"strings"
	"testing"

	"github.com/yaklang/secvec/morpheme"
)

func TestMorphemeSettingValues(t *testing.T) {
	w := morpheme.NewWorkspace()
	closed := func(s string) bool {
		w.Reset(morpheme.DefaultConfig())
		w.ObserveLayout()
		w.FeedChunk([]byte(s))
		w.Finish()
		r := w.CompleteLayout()
		return scalarSettings(r) || passiveElements(r)
	}
	const head = "</files></defaultDocument></system.webServer></configuration>"
	const root = "<configuration><system.webServer><defaultDocument><files>"
	const page = root + "<clear/><add value=\"start.htm\"/>" + head
	const asset = "<configuration><system.webServer><staticContent><mimeMap mimeType=\"image/png\" fileExtension=\".png\"/></staticContent></system.webServer></configuration>"
	for _, s := range []string{page, asset, "max_execution_time=25\npost_max_size = 1G\n", "<?xml version=\"1.0\"?>\n" + page} {
		if !closed(s) {
			t.Errorf("lost record %q", s)
		}
	}
	for _, s := range []string{"display_errors=on", "post_max_size=3M extra", "max_input_vars=2\nmax_input_vars=3", "memory_limit=\n25M", "[Main]", "memory_limit=1.5", "memory_limit=1 K",
		root + "<clear/>" + head, strings.Replace(page, "start.htm", "entry.dat", 1), strings.Replace(page, "start.htm", "assets/start.htm", 1),
		strings.Replace(page, "<clear/>", "<clear/><extra/>", 1), strings.Replace(page, "<add", "<add other=\"y\"", 1),
		strings.Replace(asset, ".png", ".txt", 1), strings.Replace(asset, ".png", "entry.png", 1), page + "note",
		"<configuration><appSettings><add value=\"Blue\" value=\"Red\"/></appSettings></configuration>"} {
		if closed(s) {
			t.Errorf("unexpected proof for %q", s)
		}
	}
}
