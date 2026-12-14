//go:build minirehs_regions

package offline

import (
	"fmt"
	"math/rand"
	"strings"
)

// EdgeControl preserves the original synthetic preference record. The
// detector now recognizes this shape without a tenant-specific rule.
func EdgeControl(n int) []byte {
	return edgePreferences(n, false)
}

// EdgeListControl uses an ordered list of preference pairs. Only use
// these synthetic controls to exercise a local model lifecycle, never
// to estimate real-world precision or recall.
func EdgeListControl(n int) []byte {
	return edgePreferences(n, true)
}

func edgePreferences(n int, list bool) []byte {
	r := rand.New(rand.NewSource(int64(n + 1)))
	text := func() string {
		var b strings.Builder
		for k := 0; k < 3+r.Intn(12); k++ {
			b.WriteByte('a' + byte(r.Intn(26)))
		}
		return b.String()
	}
	template := "{&quot;v&quot;:1,&quot;p&quot;:{&quot;a&quot;:&quot;%s&quot;,&quot;b&quot;:&quot;%s&quot;}}"
	if list {
		template = "[[&quot;a&quot;,&quot;%s&quot;],[&quot;b&quot;,&quot;%s&quot;]]"
	}
	val := fmt.Sprintf(template, text(), text())
	body := fmt.Sprintf("{\"document\":\"%s\"}", val)
	return []byte(fmt.Sprintf("POST /prefs HTTP/1.1\r\nHost: control.invalid\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", len(body), body))
}
