//go:build secvec_accuracy_wip

package secvec_tests

import (
	"strings"
	"testing"

	"github.com/yaklang/secvec"
)

const codeExample = "<h2>Widget</h2>\n<pre><code>&lt;svg title='help'&gt;</code></pre>\n"

const regionAction = "<svg onload='confirm(19)'>"

func TestDocumentMarkupRange(t *testing.T) {
	m, err := secvec.DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	for _, count := range []int{1, 6, 18} {
		prefix := strings.Repeat(codeExample, count)
		raw := prefix + regionAction + "<p>End</p>"
		r, err := m.DetectPayload([]byte(raw))
		if err != nil || !r.Alert || r.Family != secvec.ClassXSS || r.ScannedBytes != len(raw) || !r.Evidence.Localized ||
			r.Evidence.ByteStart != len(prefix) || r.Evidence.ByteEnd != len(prefix)+len(regionAction) || r.Evidence.Index < 0 || r.Evidence.Index >= r.Segments {
			t.Errorf("count %d family %s alert %t segments %d evidence %+v err %v", count, r.Family, r.Alert, r.Segments, r.Evidence, err)
		}
	}
}
