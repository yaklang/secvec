//go:build minirehs_regions

package offline

import (
	"fmt"
	"math/rand"
	"strings"
)

// EdgeControl generates harmless, synthetic entity-escaped preferences
// for exercising a local model lifecycle. The inputs share a template.
// They must never be used to estimate real-world precision or recall.
func EdgeControl(n int) []byte {
	r := rand.New(rand.NewSource(int64(n + 1)))
	text := func() string {
		var b strings.Builder
		for k := 0; k < 3+r.Intn(12); k++ {
			b.WriteByte('a' + byte(r.Intn(26)))
		}
		return b.String()
	}
	val := fmt.Sprintf("{&quot;v&quot;:1,&quot;p&quot;:{&quot;a&quot;:&quot;%s&quot;,&quot;b&quot;:&quot;%s&quot;}}", text(), text())
	body := fmt.Sprintf("{\"document\":\"%s\"}", val)
	return []byte(fmt.Sprintf("POST /prefs HTTP/1.1\r\nHost: control.invalid\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", len(body), body))
}
